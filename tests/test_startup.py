"""The real ``brain-mcp-server`` process: it refuses unsafe configuration and serves when valid.

Each test starts the actual entrypoint as a subprocess (the same code path as the
container) and checks the exit code and the stderr text. Error messages must name
the variable or file and never echo its value.
"""

from __future__ import annotations

import base64
import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from brain_mcp.allowlist import LOCAL_WRITE_TOOLS, READ_TOOLS
from brain_mcp.http.server import FORBIDDEN_ENV

from .conftest import (
    ADMIN_PASSWORD,
    CLIENT_ID,
    CLIENT_SECRET,
    MCP_HEADERS,
    ORIGIN_SECRET,
    install_secrets,
)


def _hash(password: str = ADMIN_PASSWORD) -> str:
    done = subprocess.run(
        [sys.executable, "-m", "brain_mcp.http.hash_password"],
        input=password + "\n",
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return done.stdout.strip()


@pytest.fixture(scope="module")
def good_hash() -> str:
    return _hash()


def _env(tmp_path: Path, **overrides: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PUBLIC_BASE_URL": "https://brain.example.org/ignored/path",
        "OAUTH_CLIENT_ID": CLIENT_ID,
        "DATA_DIR": str(tmp_path / "data"),
        "REPO_URL": f"file://{tmp_path}/no-such-remote.git",
        "REPO_DIR": str(tmp_path / "repo"),
        "BRAIN_MCP_TEST_ALLOW": "1",
        "BRAIN_MCP_TEST_SECRETS_DIR": str(tmp_path / "secrets"),
    }
    env.update(overrides)
    return env


def _install(tmp_path: Path, good_hash: str, **content: str) -> None:
    install_secrets(
        str(tmp_path / "secrets"), content={"admin_password_hash": good_hash, **content}
    )


def _run(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "brain_mcp.server"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize(
    ("override", "message", "secret"),
    [
        ({"PUBLIC_BASE_URL": ""}, "PUBLIC_BASE_URL", ""),
        ({"PUBLIC_BASE_URL": "brain.example.org"}, "PUBLIC_BASE_URL", "brain.example.org"),
        ({"PUBLIC_BASE_URL": "http://brain.example.org"}, "https", ""),
        ({"OAUTH_CLIENT_ID": ""}, "OAUTH_CLIENT_ID", ""),
        ({"MCP_RATE_LIMIT_PER_MIN": "0"}, "MCP_RATE_LIMIT_PER_MIN", ""),
        ({"BRAIN_MCP_PORT": "not-a-port"}, "BRAIN_MCP_PORT", "not-a-port"),
        ({"REPO_URL": ""}, "REPO_URL", ""),
        ({"REPO_URL": "https://evil.example/x.git"}, "REPO_URL", "evil.example"),
        ({"REPO_URL": "git@gitlab.com:org/vault.git"}, "REPO_URL", "gitlab.com"),
        ({"REPO_URL": "git@github.com:org/../vault.git"}, "REPO_URL", ""),
        ({"VAULT_RULES_FILE": "/no/such/vault-rules.md"}, "VAULT_RULES_FILE", "/no/such"),
        ({"PULL_DEBOUNCE_SEC": "soon"}, "PULL_DEBOUNCE_SEC", "soon"),
        ({"EXCLUDE_GLOBS": "/abs/**"}, "EXCLUDE_GLOBS", "/abs"),
        ({"TRUST_PROXY_HOPS": "9"}, "TRUST_PROXY_HOPS", ""),
        ({"WRITE_TOOLS_ENABLED": "yes"}, "WRITE_TOOLS_ENABLED", "yes"),
        ({"WRITE_ALLOWED_PREFIXES": "Journal"}, "WRITE_ALLOWED_PREFIXES", "Journal"),
        ({"WRITE_ALLOWED_PREFIXES": "../secret/"}, "WRITE_ALLOWED_PREFIXES", "secret"),
        ({"WRITE_ALLOWED_PREFIXES": ".hidden/"}, "WRITE_ALLOWED_PREFIXES", "hidden"),
        ({"WRITE_ALLOWED_PREFIXES": "/abs/"}, "WRITE_ALLOWED_PREFIXES", "abs"),
        ({"GIT_AUTHOR_EMAIL": "evil<x>@example.org"}, "GIT_AUTHOR_EMAIL", "evil"),
        ({"GIT_AUTHOR_NAME": "Line\nBreak"}, "GIT_AUTHOR_NAME", "Break"),
        (
            {"PUBLIC_BASE_URL": "https://user:hunter2@brain.example.org"},
            "credentials",
            "hunter2",
        ),
    ],
)
def test_invalid_config_is_refused_without_echoing_the_value(
    tmp_path: Path, good_hash: str, override: dict[str, str], message: str, secret: str
) -> None:
    _install(tmp_path, good_hash)
    done = _run(_env(tmp_path, **override))
    assert done.returncode != 0
    assert message in done.stderr
    if secret:
        assert secret not in done.stderr + done.stdout


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("oauth_client_secret", "short-secret"),
        ("origin_secret", "short-secret"),
        ("admin_password_hash", "plaintext-hash"),
    ],
)
def test_invalid_secret_file_is_refused_without_echoing_the_value(
    tmp_path: Path, good_hash: str, name: str, value: str
) -> None:
    _install(tmp_path, good_hash, **{name: value})
    done = _run(_env(tmp_path))
    assert done.returncode != 0
    assert name in done.stderr
    assert value not in done.stderr + done.stdout


HERMES_REDIRECT = "http://localhost:47813/callback"


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"HERMES_OAUTH_CLIENT_ID": CLIENT_ID}, "must differ from OAUTH_CLIENT_ID"),
        ({"HERMES_OAUTH_CLIENT_ID": "not a plain id"}, "HERMES_OAUTH_CLIENT_ID"),
        ({"HERMES_OAUTH_CLIENT_ID": "x" * 65}, "HERMES_OAUTH_CLIENT_ID"),
        ({"HERMES_OAUTH_CLIENT_ID": "hermes\n"}, "HERMES_OAUTH_CLIENT_ID"),
        (
            {
                "HERMES_OAUTH_CLIENT_ID": "hermes",
                "ALLOWED_REDIRECT_URIS": f"https://claude.ai/api/mcp/auth_callback,{HERMES_REDIRECT}",
            },
            "Hermes redirect URI belongs to the Hermes client only",
        ),
    ],
)
def test_invalid_hermes_client_config_is_refused(
    tmp_path: Path, good_hash: str, override: dict[str, str], message: str
) -> None:
    _install(tmp_path, good_hash)
    done = _run(_env(tmp_path, **override))
    assert done.returncode != 0
    assert message in done.stderr


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"PUBLIC_OAUTH_CLIENT_ID": CLIENT_ID}, "must differ from OAUTH_CLIENT_ID"),
        (
            {"HERMES_OAUTH_CLIENT_ID": "hermes", "PUBLIC_OAUTH_CLIENT_ID": "hermes"},
            "must differ from HERMES_OAUTH_CLIENT_ID",
        ),
        ({"PUBLIC_OAUTH_CLIENT_ID": "not a plain id"}, "PUBLIC_OAUTH_CLIENT_ID"),
        ({"PUBLIC_OAUTH_CLIENT_ID": "x" * 65}, "PUBLIC_OAUTH_CLIENT_ID"),
        ({"PUBLIC_OAUTH_CLIENT_ID": "nod\n"}, "PUBLIC_OAUTH_CLIENT_ID"),
        (
            {
                "PUBLIC_OAUTH_CLIENT_ID": "nod",
                "PUBLIC_REDIRECT_URIS": "http://localhost:4310/api/apps/callback,"
                "https://claude.ai/api/mcp/auth_callback",
            },
            "PUBLIC_REDIRECT_URIS: must not contain a redirect URI of another client",
        ),
        (
            {"PUBLIC_OAUTH_CLIENT_ID": "nod", "PUBLIC_REDIRECT_URIS": HERMES_REDIRECT},
            "PUBLIC_REDIRECT_URIS: must not contain a redirect URI of another client",
        ),
        (
            {"PUBLIC_OAUTH_CLIENT_ID": "nod", "PUBLIC_REDIRECT_URIS": " , "},
            "PUBLIC_REDIRECT_URIS: must list at least one redirect URI",
        ),
        *(
            (
                {"PUBLIC_OAUTH_CLIENT_ID": "nod", "PUBLIC_REDIRECT_URIS": uri},
                "PUBLIC_REDIRECT_URIS: each entry must be https, or http on a loopback host",
            )
            for uri in (
                "https://nod.example; script-src 'unsafe-inline'",
                "https://a.example/cb https://b.example/cb",
                "https://*/cb",
                "https://nod.example/cb#frag",
                "https://nod.example/cb#",
                "http://evil.example/cb",
                "http://localhost.evil.example/cb",
                "ftp://localhost/cb",
                "not a url",
                "https:///cb",
                "https://user:pw@nod.example/cb",
                "http://localhost:99999/cb",
            )
        ),
    ],
)
def test_invalid_public_client_config_is_refused(
    tmp_path: Path, good_hash: str, override: dict[str, str], message: str
) -> None:
    _install(tmp_path, good_hash)
    done = _run(_env(tmp_path, **override))
    assert done.returncode != 0
    assert message in done.stderr


@pytest.mark.parametrize(
    ("content", "mode", "message"),
    [
        ("h" * 40, 0o644, "0600"),  # group/other access
        ("h" * 40, 0o640, "0600"),
        ("short-hermes-secret", 0o600, "at least 32"),
        (CLIENT_SECRET, 0o600, "must differ from oauth_client_secret"),
    ],
)
def test_invalid_hermes_secret_file_is_refused_without_echoing_the_value(
    tmp_path: Path, good_hash: str, content: str, mode: int, message: str
) -> None:
    _install(tmp_path, good_hash)
    install_secrets(
        str(tmp_path / "secrets"),
        only=("hermes_oauth_client_secret",),
        content={"hermes_oauth_client_secret": content},
        mode=mode,
    )
    done = _run(_env(tmp_path, HERMES_OAUTH_CLIENT_ID="hermes"))
    assert done.returncode != 0
    assert "hermes_oauth_client_secret" in done.stderr and message in done.stderr
    assert content not in done.stderr + done.stdout


def test_weak_scrypt_cost_is_refused(tmp_path: Path) -> None:
    weak = "scrypt$1024$8$1$" + base64.b64encode(b"s" * 16).decode() + "$"
    weak += base64.b64encode(b"h" * 32).decode()
    _install(tmp_path, weak)
    done = _run(_env(tmp_path))
    assert done.returncode != 0
    assert "scrypt N" in done.stderr


@pytest.mark.parametrize("name", sorted(FORBIDDEN_ENV))
def test_secret_env_vars_abort_startup(tmp_path: Path, good_hash: str, name: str) -> None:
    _install(tmp_path, good_hash)
    done = _run(_env(tmp_path, **{name: "something-private"}))
    assert done.returncode != 0
    assert name in done.stderr
    assert "something-private" not in done.stderr + done.stdout


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_secret_file_too_open_aborts_startup(tmp_path: Path, good_hash: str, mode: int) -> None:
    _install(tmp_path, good_hash)
    os.chmod(tmp_path / "secrets" / "oauth_client_secret", mode)
    done = _run(_env(tmp_path))
    assert done.returncode != 0
    assert "oauth_client_secret" in done.stderr
    assert "0600" in done.stderr
    assert CLIENT_SECRET not in done.stderr + done.stdout


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to give the file to another user")
def test_secret_file_owned_by_another_user_aborts_startup(tmp_path: Path, good_hash: str) -> None:
    _install(tmp_path, good_hash)
    os.chown(tmp_path / "secrets" / "origin_secret", 12345, 12345)
    done = _run(_env(tmp_path))
    assert done.returncode != 0
    assert "origin_secret" in done.stderr
    assert "owned" in done.stderr


def test_secret_file_symlink_aborts_startup(tmp_path: Path, good_hash: str) -> None:
    _install(tmp_path, good_hash)
    target = tmp_path / "elsewhere"
    target.write_text(ORIGIN_SECRET)
    target.chmod(0o600)
    link = tmp_path / "secrets" / "origin_secret"
    link.unlink()
    link.symlink_to(target)
    done = _run(_env(tmp_path))
    assert done.returncode != 0
    assert "origin_secret" in done.stderr


def test_test_switches_refused_without_allow_flag(tmp_path: Path, good_hash: str) -> None:
    _install(tmp_path, good_hash)
    for switch in (
        "BRAIN_MCP_TEST_SECRETS_DIR",
        "BRAIN_MCP_TEST_SECRET_POLL_S",
        "BRAIN_MCP_TEST_GIT_TIMEOUT_S",
    ):
        env = _env(tmp_path, BRAIN_MCP_TEST_SECRET_POLL_S="0.2")
        del env["BRAIN_MCP_TEST_ALLOW"]
        env[switch] = env.get(switch) or "0.2"
        done = _run(env)
        assert done.returncode != 0
        assert switch in done.stderr
        assert "BRAIN_MCP_TEST_ALLOW" in done.stderr
    env = _env(tmp_path, BRAIN_MCP_TEST_NO_SUCH_SWITCH="1")
    done = _run(env)
    assert done.returncode != 0
    assert "BRAIN_MCP_TEST_NO_SUCH_SWITCH" in done.stderr


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _Proc:
    def __init__(self, proc: subprocess.Popen[str], port: int) -> None:
        self.proc = proc
        self.port = port

    def get(self, path: str, origin: bool = True) -> httpx.Response:
        headers = {"Host": f"localhost:{self.port}"}
        if origin:
            headers["X-Main-Auth"] = ORIGIN_SECRET
        return httpx.get(f"http://127.0.0.1:{self.port}{path}", headers=headers, timeout=3)

    def post(self, path: str, content: str = "{}") -> httpx.Response:
        headers = {"Host": f"localhost:{self.port}", "X-Main-Auth": ORIGIN_SECRET, **MCP_HEADERS}
        return httpx.post(
            f"http://127.0.0.1:{self.port}{path}", headers=headers, content=content, timeout=3
        )

    def wait_until(self, path: str, status: int, seconds: float = 30) -> httpx.Response | None:
        deadline = time.time() + seconds
        last: httpx.Response | None = None
        while time.time() < deadline:
            try:
                last = self.get(path)
                if last.status_code == status:
                    return last
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        return last


@pytest.fixture
def started(tmp_path: Path, good_hash: str) -> Iterator[tuple[_Proc, Path]]:
    """The real server as a subprocess; a fixture so the test can install secrets late."""
    port = _free_port()
    env = _env(
        tmp_path,
        PUBLIC_BASE_URL=f"http://localhost:{port}",
        BRAIN_MCP_PORT=str(port),
        BRAIN_MCP_HOST="127.0.0.1",
        BRAIN_MCP_TEST_SECRET_POLL_S="0.2",
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "brain_mcp.server"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        yield _Proc(proc, port), tmp_path
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=15)


def test_valid_config_serves_and_logs_the_allowlist(
    started: tuple[_Proc, Path], good_hash: str
) -> None:
    srv, tmp_path = started
    _install(tmp_path, good_hash)
    resp = srv.wait_until("/.well-known/oauth-protected-resource/mcp", 200)
    assert resp is not None and '"resource"' in resp.text
    assert srv.get("/healthz").status_code == 404
    assert srv.get("/.well-known/oauth-protected-resource/mcp", origin=False).status_code == 403
    srv.proc.terminate()
    out, _ = srv.proc.communicate(timeout=15)
    assert (
        f"Tool allowlist: {len(READ_TOOLS)} read-only + {len(LOCAL_WRITE_TOOLS)} local-write"
        " + 0 write" in out  # write tools are off unless WRITE_TOOLS_ENABLED=1
    )
    assert "/healthz" not in out
    assert ORIGIN_SECRET not in out and CLIENT_SECRET not in out


def test_missing_secret_files_503_then_200_without_restart(
    started: tuple[_Proc, Path], good_hash: str
) -> None:
    srv, tmp_path = started
    (tmp_path / "secrets").mkdir(mode=0o700)  # the volume exists, the files are not installed yet
    paths = ["/.well-known/oauth-protected-resource/mcp", "/authorize", "/token", "/", "/nope"]
    first = srv.wait_until(paths[0], 503)
    assert first is not None and first.status_code == 503
    assert srv.get(paths[1]).status_code == 503
    assert srv.post("/token").status_code == 503
    assert srv.post("/mcp").status_code == 503
    assert srv.get("/", origin=False).status_code == 503
    pid_before = srv.proc.pid
    # Only some files: still 503 (all three are needed), and the server keeps waiting.
    install_secrets(str(tmp_path / "secrets"), only=("oauth_client_secret",))
    time.sleep(0.5)
    assert srv.get(paths[0]).status_code == 503
    _install(tmp_path, good_hash)
    ok = srv.wait_until(paths[0], 200, seconds=10)
    assert ok is not None and ok.status_code == 200, "no 200 after the files were installed"
    assert srv.proc.poll() is None and srv.proc.pid == pid_before  # same process, no restart
    assert srv.get("/nope").status_code == 404
    assert srv.get("/nope", origin=False).status_code == 403
    srv.proc.terminate()
    out, _ = srv.proc.communicate(timeout=15)
    assert "waiting for secrets" in out
    assert "oauth_client_secret" in out  # names only
    assert CLIENT_SECRET not in out and ORIGIN_SECRET not in out
