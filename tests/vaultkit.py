"""A real git vault for the integration tests: a bare remote and a "peer" working clone.

No git is mocked. The server under test clones ``Vault.url`` (a ``file://`` URL that is
accepted only with ``BRAIN_MCP_TEST_ALLOW=1``); the tests change the vault through
``Vault.peer`` exactly as obsidian-git in a second clone would (commit, push, rewrite history).
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import unicodedata
from dataclasses import dataclass
from pathlib import Path

_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_AUTHOR_NAME": "Peer",
    "GIT_AUTHOR_EMAIL": "peer@example.invalid",
    "GIT_COMMITTER_NAME": "Peer",
    "GIT_COMMITTER_EMAIL": "peer@example.invalid",
    "HOME": "/tmp",
    "LC_ALL": "C.UTF-8",
}


def git(cwd: Path, *args: str, check: bool = True, extra_env: dict[str, str] | None = None) -> str:
    """Run git in ``cwd`` with a clean environment; returns stdout (text, stripped)."""
    env = {"PATH": os.environ.get("PATH", ""), **_ENV, **(extra_env or {})}
    done = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if check and done.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def git_rc(cwd: Path, *args: str, extra_env: dict[str, str] | None = None) -> int:
    """Exit code of a git command (for checks that must fail)."""
    env = {"PATH": os.environ.get("PATH", ""), **_ENV, **(extra_env or {})}
    done = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, check=False, timeout=60
    )
    return done.returncode


NFD_NAME = unicodedata.normalize("NFD", "Küche")

#: The seed vault: German and English notes, umlaut paths, broken frontmatter, code fences,
#: wikilinks in every form, a big note, files the server must never expose.
SEED: dict[str, str | bytes] = {
    "Journal/2026-10-01.md": (
        "---\n"
        "title: Stadtführer Altstadt\n"
        "tags: [reise, 'projekt/alpha']\n"
        "aliases: [Altstadt]\n"
        "---\n"
        "# Rundgang\n\n"
        "Der Rundgang durch das #arbeit Viertel endet am Brunnen mit dem Hund aus Bronze.\n\n"
        "## Stationen\n\n"
        "Siehe [[Projects/Alpha#Plan|Projekt Alpha]] und [[Beta]].\n"
    ),
    "Projects/Alpha.md": (
        "# Alpha\n\n"
        "Intro text with an #project/alpha tag and a url https://example.org/#notatag here.\n\n"
        "## Plan\n\n"
        "The invoice process of the zebra team.\n\n"
        "```python\n"
        "# not a heading [[Hidden]] #nottag\n"
        "print('x')\n"
        "```\n\n"
        "## Notes\n\n"
        "Link to [[Beta|the beta]].\n"
    ),
    "Projects/Beta.md": "# Beta\n\nSee [[Alpha]] and ![[Alpha]] again.\n",
    "Areas/Größe Übersicht.md": "# Größe\n\nEine Übersicht über Größen.\n",
    f"Areas/{NFD_NAME}.md": "# Küche\n\nDie Küche der Region.\n",
    "Resources/broken.md": "---\ntitle: [unclosed\ntags: x\n---\nBody of the broken note.\n",
    "Resources/ref.md": "# Ref\n\nPoints to [[alpha|der Alpha]] and [[Alpha.md]] but not [[Alphabet]].\n",
    "Resources/code.md": "# Code\n\n```\n[[Alpha]]\n```\n",
    "Sources/big.md": "# Big clipping\n\n"
    + ("A long paragraph of clipped words. " * 40 + "\n\n") * 20,
    "Templates/t.md": "# Template\n",
    "AGENTS.md": "# Agent rules\n\nRules for agents working in the vault.\n",
    ".obsidian/workspace.json": '{"a": 1}\n',
    ".obsidian/plugins/readme.md": "# Plugin readme\n",
    ".claude/notes.md": "# Claude dir\n",
    "bin.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
}

#: Every path of SEED that the server may read, index and list.
ALLOWED_SEED_PATHS = sorted(
    unicodedata.normalize("NFC", p)
    for p in SEED
    if p.endswith(".md") and not any(seg.startswith(".") for seg in p.split("/"))
)


class Peer:
    """The working clone of the vault owner: commits and pushes like obsidian-git."""

    def __init__(self, path: Path, url: str) -> None:
        self.path = path
        git(path.parent, "clone", "-q", url, str(path))
        git(path, "checkout", "-q", "-B", "main")

    def git(self, *args: str, **kwargs: object) -> str:
        return git(self.path, *args, **kwargs)  # type: ignore[arg-type]

    def write(self, rel: str, content: str | bytes) -> None:
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, str):
            target.write_text(content, encoding="utf-8")
        else:
            target.write_bytes(content)

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")

    def commit_files(self, files: dict[str, str | bytes], message: str = "peer: update") -> str:
        for rel, content in files.items():
            self.write(rel, content)
        self.git("add", "--", *files)
        self.git("commit", "-q", "-m", message)
        self.git("push", "-q", "origin", "HEAD:main")
        return self.head()

    def commit_and_push(self, rel: str, text: str, message: str | None = None) -> str:
        return self.commit_files({rel: text}, message or f"peer: {rel}")

    def remove_and_push(self, rel: str) -> str:
        self.git("rm", "-q", "--", rel)
        self.git("commit", "-q", "-m", f"peer: remove {rel}")
        self.git("push", "-q", "origin", "HEAD:main")
        return self.head()

    def symlink_and_push(self, rel: str, target: str) -> str:
        link = self.path / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)
        self.git("add", "--", rel)
        self.git("commit", "-q", "-m", f"peer: symlink {rel}")
        self.git("push", "-q", "origin", "HEAD:main")
        return self.head()

    def force_rewrite(
        self, rel: str = "Projects/Beta.md", text: str = "# Beta\n\nRewritten.\n"
    ) -> str:
        """Rewrite the last commit and force-push: the history on the remote diverges."""
        self.write(rel, text)
        self.git("add", "--", rel)
        self.git("commit", "-q", "--amend", "-m", "peer: rewritten history")
        self.git("push", "-q", "--force", "origin", "HEAD:main")
        return self.head()


@dataclass
class Vault:
    root: Path
    remote_dir: Path
    peer: Peer

    @property
    def url(self) -> str:
        return f"file://{self.remote_dir}"

    def hide_remote(self) -> None:
        """Make the remote unreachable (as if GitHub or the network were gone)."""
        self.remote_dir.rename(self.remote_dir.with_suffix(".gone"))

    def restore_remote(self) -> None:
        self.remote_dir.with_suffix(".gone").rename(self.remote_dir)


def make_vault(root: Path, seed: dict[str, str | bytes] | None = None) -> Vault:
    """A bare remote with the seed vault pushed to ``main`` plus a peer clone of it."""
    root.mkdir(parents=True, exist_ok=True)
    remote = root / "remote.git"
    git(root, "init", "-q", "--bare", "-b", "main", str(remote))
    git(remote, "config", "uploadpack.allowFilter", "true")
    git(remote, "config", "uploadpack.allowAnySHA1InWant", "true")
    peer = Peer(root / "peer", f"file://{remote}")
    peer.commit_files(dict(SEED if seed is None else seed), "peer: seed vault")
    peer.commit_and_push("Journal/2026-10-02.md", "# Zweite Route\n\nNoch eine Route.\n")
    return Vault(root, remote, peer)


def install_upload_pack_wrapper(
    repo_dir: Path, log: Path, *, sleep_s: int = 0, pid_file: Path | None = None
) -> None:
    """Point the server clone's ``origin`` at a wrapper around git-upload-pack.

    Every fetch (and every lazy fetch) of the clone runs this program once, so ``count_runs``
    is the exact number of times the server contacted the remote. ``sleep_s`` makes the
    remote hang instead of answering.
    """
    script = repo_dir.parent / f"{repo_dir.name}-upload-pack.sh"
    script.write_text(
        f'#!/bin/sh\necho run >> "{log}"\n'
        + (
            (f"sleep {sleep_s} &\n" + (f'echo $! > "{pid_file}"\n' if pid_file else "") + "wait\n")
            if sleep_s
            else ""
        )
        + 'exec git-upload-pack "$@"\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    git(repo_dir, "config", "remote.origin.uploadpack", str(script))


def remove_upload_pack_wrapper(repo_dir: Path) -> None:
    git(repo_dir, "config", "--unset", "remote.origin.uploadpack")


def count_runs(log: Path) -> int:
    return len(log.read_text().splitlines()) if log.exists() else 0


def rmtree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def process_alive(pid: int) -> bool:
    """True if ``pid`` exists and is not a zombie."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"
