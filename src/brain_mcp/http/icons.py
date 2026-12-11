"""``serverInfo.icons`` as base64 ``data:`` URIs built from the packaged static files.

The MCP spec allows ``data:`` URIs for icons; they need no external fetch and
no public URL, so they also work in stdio mode. The bytes are the exact files
the gateway serves at ``/icon-192.png`` and ``/favicon.svg``. The 512 px PNG
is left out on purpose to keep every ``initialize`` response small.
"""

from __future__ import annotations

import base64
import functools
from importlib import resources

from mcp.types import Icon

# (packaged file, media type, sizes) in the order clients should prefer them.
_DATA_ICONS = (
    ("icon-192.png", "image/png", ["192x192"]),
    ("favicon.svg", "image/svg+xml", ["any"]),
)


@functools.cache
def _data_icons() -> tuple[Icon, ...]:
    root = resources.files("brain_mcp.http") / "static"
    icons = []
    for name, ctype, sizes in _DATA_ICONS:
        payload = base64.b64encode((root / name).read_bytes()).decode("ascii")
        icons.append(Icon(src=f"data:{ctype};base64,{payload}", mimeType=ctype, sizes=sizes))
    return tuple(icons)


def data_uri_icons() -> list[Icon]:
    """Fresh list of the data-URI icons (built once, shared immutable bytes)."""
    return [icon.model_copy() for icon in _data_icons()]
