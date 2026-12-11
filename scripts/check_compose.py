"""Host check (stdlib only): compose invariants.

Input: JSON of `docker compose config --format json` on stdin. Prints COMPOSE OK or one
COMPOSE FAIL line per violated invariant. Used by scripts/full-gate.sh
once docker-compose.yml exists.
"""

from __future__ import annotations

import json
import sys
from typing import Any

SERVICES = {"brain-mcp", "embedder"}
TMPFS_PREFIX = "/tmp:"  # noqa: S108
SECRET_ENV = (
    "GIT_SSH_KEY",
    "GIT_SSH_COMMAND",
    "OAUTH_CLIENT_SECRET",
    "HERMES_OAUTH_CLIENT_SECRET",
    "ADMIN_PASSWORD_HASH",
)


def check(config: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    def need(cond: bool, msg: str) -> None:
        if not cond:
            errors.append(msg)

    services: dict[str, Any] = config["services"]
    need(set(services) == SERVICES, "services must be exactly brain-mcp and embedder")
    for name, svc in services.items():
        need(svc.get("read_only") is True, f"{name}: read_only")
        need(svc.get("cap_drop") == ["ALL"], f"{name}: cap_drop ALL")
        need("no-new-privileges:true" in svc.get("security_opt", []), f"{name}: no-new-privileges")
        need(bool(svc.get("mem_limit")), f"{name}: mem_limit")
        need(bool(svc.get("cpus")), f"{name}: cpus")
        need(bool(svc.get("pids_limit")), f"{name}: pids_limit")
        need(not svc.get("ports") and not svc.get("labels"), f"{name}: no ports, no labels")
        need("healthcheck" in svc, f"{name}: healthcheck")
        need(
            "--sync-age" not in str(svc.get("healthcheck", {}).get("test")),
            f"{name}: the container healthcheck is liveness only (sync age is a host monitor)",
        )
        need(
            "network" not in (svc.get("build") or {}),
            f"{name}: no build.network (some platform build helpers reject it)",
        )
        need(
            any(
                str(t).startswith(TMPFS_PREFIX) and "size=64m" in str(t)
                for t in svc.get("tmpfs", [])
            ),
            f"{name}: tmpfs /tmp size=64m",
        )
    mcp = services.get("brain-mcp", {})
    volumes = {v["target"]: v for v in mcp.get("volumes", [])}
    need(set(volumes) == {"/repo", "/data", "/secrets"}, "brain-mcp mounts /repo, /data, /secrets")
    need(volumes.get("/secrets", {}).get("read_only") is True, "brain-mcp: /secrets read-only")
    mcp_env = mcp.get("environment", {})
    need(mcp_env.get("TRUST_PROXY_HOPS") == "0", "brain-mcp: 0 trusted proxy hops")
    need(
        mcp_env.get("CLIENT_IP_HEADER", "") == "",
        "brain-mcp: client address header off by default (a client could spoof it)",
    )
    need("EXCLUDE_GLOBS" in mcp_env, "brain-mcp: EXCLUDE_GLOBS is forwarded (privacy filter)")
    need("APPEND_ONLY_NOTES" in mcp_env, "brain-mcp: APPEND_ONLY_NOTES is forwarded (write guard)")
    for name in (*SECRET_ENV, "BRAIN_MAIN_AUTH", "X_MAIN_AUTH"):
        need(name not in mcp_env, f"brain-mcp environment must not contain {name}")
    need(
        (mcp.get("depends_on") or {}).get("embedder", {}).get("condition") == "service_started",
        "brain-mcp: depends_on embedder with service_started (it must start without the embedder)",
    )
    need("expose" in mcp and "expose" not in services.get("embedder", {}), "only brain-mcp exposes")
    embedder_networks = services.get("embedder", {}).get("networks") or {}
    need("embed" in embedder_networks, "embedder: network embed")
    need((config.get("networks") or {}).get("embed", {}).get("internal") is True, "embed: internal")
    return errors


def main() -> int:
    errors = check(json.load(sys.stdin))
    for error in errors:
        print("COMPOSE FAIL:", error, file=sys.stderr)
    if not errors:
        print("COMPOSE OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
