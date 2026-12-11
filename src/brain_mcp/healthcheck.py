"""Container healthcheck (liveness) and a separate sync-age check for a host monitor.

Default mode: the server answers the metadata document, with the origin header read from the secrets
file, so it fails while the secrets are missing. This is the container healthcheck and stays liveness
only: a reverse proxy may drop unhealthy containers, so a GitHub or deploy-key outage must not take
stale reads offline.

``--sync-age``: exit 1 when the marker file that ``GitSync`` touches after every successful sync (and at
start) is older than ``SYNC_MAX_AGE_S``. A host monitor runs it with ``docker exec``.
Never prints anything.
"""

from __future__ import annotations

import os
import sys
import time
import urllib.request
from collections.abc import Mapping

from .config import SYNC_MARKER
from .http.config import HttpConfig

#: About three missed scheduler rounds (SYNC_INTERVAL_SEC defaults to 600 s).
SYNC_MAX_AGE_S = 1800.0
_PRM_PATH = "/.well-known/oauth-protected-resource/mcp"


def check(env: Mapping[str, str]) -> bool:
    try:
        config = HttpConfig.from_env(env)
        with open(os.path.join(config.secrets_dir, "origin_secret")) as handle:
            secret = handle.read().strip()
        request = urllib.request.Request(
            f"http://127.0.0.1:{config.port}{_PRM_PATH}", headers={"X-Main-Auth": secret}
        )
        with urllib.request.urlopen(request, timeout=4) as response:  # noqa: S310 - loopback http
            return bool(response.status == 200)
    except (OSError, ValueError):
        return False


def sync_age_ok(env: Mapping[str, str], now: float | None = None) -> bool:
    try:
        config = HttpConfig.from_env(env)
        age = (time.time() if now is None else now) - os.stat(
            os.path.join(config.data_dir, SYNC_MARKER)
        ).st_mtime
    except (OSError, ValueError):
        return False
    return age < SYNC_MAX_AGE_S


def main() -> None:
    ok = sync_age_ok(os.environ) if "--sync-age" in sys.argv[1:] else check(os.environ)
    sys.exit(0 if ok else 1)
