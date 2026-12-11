"""REPO_URL: any SSH git server, pinned by the known_hosts file (KNOWN_HOSTS_PATH)."""

from __future__ import annotations

from pathlib import Path

import pytest

from brain_mcp.config import VaultConfig, known_hosts_name, parse_ssh_remote

ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


@pytest.mark.parametrize(
    ("url", "host", "port"),
    [
        ("git@github.com:org/vault.git", "github.com", 22),
        ("ssh://git@ssh.github.com:443/org/vault.git", "ssh.github.com", 443),
        ("git@git.example.org:me/notes.git", "git.example.org", 22),
        ("ssh://git@git.example.org/group/sub/notes.git", "git.example.org", 22),
        ("ssh://git@git.example.org:2222/me/notes.git", "git.example.org", 2222),
        ("ssh://git@10.0.0.5:2222/me/notes.git", "10.0.0.5", 2222),
    ],
)
def test_ssh_remotes_are_accepted(url: str, host: str, port: int) -> None:
    assert parse_ssh_remote(url) == (host, port)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/org/vault.git",
        "http://git.example.org/me/notes.git",
        "ext::sh -c touch% /tmp/pwned",
        "git@-oProxyCommand=touch:x/y.git",
        "ssh://git@-oProxyCommand=touch/x.git",
        "git@github.com:-u/vault.git",
        "git@github.com:org/../vault.git",
        "ssh://git@host.example/../x.git",
        "ssh://git@host.example:0/x/y.git",
        "ssh://git@host.example:65536/x/y.git",
        "ssh://root@host.example/x/y.git",
        "root@host.example:x/y.git",
        "git@host.example:x/y",
        "git@host example:x/y.git",
        "git@host.example:x y/z.git",
        "git@host.example:/abs/y.git",
        "ssh://git@[::1]/x/y.git",
        "git@host.example:x//y.git",
        "",
    ],
)
def test_other_remotes_are_refused(url: str) -> None:
    assert parse_ssh_remote(url) is None


def test_known_hosts_name_uses_brackets_for_other_ports() -> None:
    assert known_hosts_name("github.com", 22) == "github.com"
    assert known_hosts_name("ssh.github.com", 443) == "[ssh.github.com]:443"


def _base(tmp_path: Path, url: str, known_hosts: str | None) -> dict[str, str]:
    env = {
        "REPO_URL": url,
        "DATA_DIR": str(tmp_path / "data"),
        "REPO_DIR": str(tmp_path / "repo"),
        "BRAIN_MCP_TEST_ALLOW": "1",
        "BRAIN_MCP_TEST_SECRETS_DIR": str(tmp_path / "secrets"),
    }
    if known_hosts is not None:
        path = tmp_path / "known_hosts"
        path.write_text(known_hosts)
        env["KNOWN_HOSTS_PATH"] = str(path)
    return env


def test_remote_with_pinned_host_key_is_accepted(tmp_path: Path) -> None:
    hosts = f"# comment\n[git.example.org]:2222 {ED}\ngithub.com {ED}\n"
    url = "ssh://git@git.example.org:2222/me/notes.git"
    config = VaultConfig.from_env(_base(tmp_path, url, hosts))
    assert config.repo_url == url
    gh = VaultConfig.from_env(_base(tmp_path, "git@github.com:org/vault.git", hosts))
    assert gh.repo_branch == "main"


@pytest.mark.parametrize(
    "hosts",
    [
        f"github.com {ED}\n",  # other host only
        f"git.example.org {ED}\n",  # right host, wrong port
        f"@revoked [git.example.org]:2222 {ED}\n",  # revoked is not a pin
        f"|1|abc=|def= {ED}\n",  # a hash of another name
        f"git.example.org\xa0{ED}\n",  # no-break space pasted from a web page: ssh sees no host field
        f"*.example.org,![git.example.org]:2222 {ED}\n",  # negated
        "",
    ],
)
def test_remote_without_pinned_host_key_is_refused(tmp_path: Path, hosts: str) -> None:
    url = "ssh://git@git.example.org:2222/me/notes.git"
    with pytest.raises(ValueError, match="KNOWN_HOSTS_PATH") as err:
        VaultConfig.from_env(_base(tmp_path, url, hosts))
    assert "git.example.org" not in str(err.value)


def test_missing_known_hosts_file_is_refused(tmp_path: Path) -> None:
    env = _base(tmp_path, "git@git.example.org:me/notes.git", None)
    env["KNOWN_HOSTS_PATH"] = str(tmp_path / "missing")
    with pytest.raises(ValueError, match="KNOWN_HOSTS_PATH"):
        VaultConfig.from_env(env)


@pytest.mark.parametrize(
    "hosts",
    [
        f"github.com,git.example.org {ED}\n",
        f"*.example.org {ED}\n",  # wildcard, as ssh matches it
        f"# caf\xe9 latin-1 comment\ngit.example.org {ED}\r\n",
    ],
)
def test_entries_match_like_ssh(tmp_path: Path, hosts: str) -> None:
    path = tmp_path / "known_hosts"
    path.write_bytes(hosts.encode("latin-1"))
    env = _base(tmp_path, "git@git.example.org:me/notes.git", None)
    env["KNOWN_HOSTS_PATH"] = str(path)
    assert VaultConfig.from_env(env).repo_url.startswith("git@git.example.org:")
