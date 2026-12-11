"""Public icon routes, landing page, serverInfo icons and generator determinism."""

from __future__ import annotations

import base64
import importlib.util
import json
import zlib
from pathlib import Path
from types import ModuleType

import pytest

from brain_mcp.server import build_server

from .conftest import MCP_HEADERS, PUBLIC_HOST, Server, mcp_initialize, obtain_tokens

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "brain_mcp" / "http" / "static"

ICON_ROUTES = {
    "/favicon.ico": ("image/x-icon", "favicon.ico"),
    "/favicon.svg": ("image/svg+xml", "favicon.svg"),
    "/apple-touch-icon.png": ("image/png", "apple-touch-icon.png"),
    "/icon-192.png": ("image/png", "icon-192.png"),
    "/icon-512.png": ("image/png", "icon-512.png"),
}


@pytest.mark.parametrize("path", ICON_ROUTES)
def test_icon_get_and_head(server: Server, path: str) -> None:
    ctype, name = ICON_ROUTES[path]
    expected = (STATIC / name).read_bytes()
    with server.client() as http:  # no Authorization header
        get = http.get(path)
        head = http.head(path)
    assert get.status_code == 200
    assert get.content == expected
    assert get.headers["content-type"] == ctype
    assert get.headers["cache-control"] == "public, max-age=86400"
    assert get.headers["x-content-type-options"] == "nosniff"
    assert "max-age=31536000" in get.headers["strict-transport-security"]
    assert "server" not in get.headers
    if path.endswith(".svg"):
        assert (
            get.headers["content-security-policy"]
            == "default-src 'none'; style-src 'unsafe-inline'"
        )
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-type"] == ctype
    assert head.headers["content-length"] == str(len(expected))


@pytest.mark.parametrize("path", ["/", *ICON_ROUTES])
def test_icon_paths_reject_other_methods(server: Server, path: str) -> None:
    with server.client() as http:
        for method in ("POST", "PUT", "DELETE"):
            assert http.request(method, path).status_code == 404


def test_landing_page_links_icons(server: Server) -> None:
    with server.client() as http:
        resp = http.get("/")
        head = http.head("/")
        query = http.get("/?x=1")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "text/html; charset=utf-8"
    assert resp.headers["content-security-policy"] == (
        "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
    )
    assert resp.headers["x-content-type-options"] == "nosniff"
    html = resp.text
    assert "<title>Brain MCP</title>" in html
    assert '<link rel="icon" href="/favicon.svg" type="image/svg+xml">' in html
    assert '<link rel="icon" href="/favicon.ico" sizes="any">' in html
    assert '<link rel="apple-touch-icon" href="/apple-touch-icon.png">' in html
    assert "<script" not in html
    assert head.status_code == 200 and head.content == b""
    assert query.status_code == 200  # the query string is ignored, not routed


def test_mcp_still_needs_a_token(server: Server) -> None:
    with server.client() as http:
        resp = http.post("/mcp", headers=MCP_HEADERS, content="{}")
    assert resp.status_code == 401


def _decode(src: str, mime: str) -> bytes:
    prefix = f"data:{mime};base64,"
    assert src.startswith(prefix)
    return base64.b64decode(src[len(prefix) :], validate=True)


def test_server_info_carries_icons(server: Server) -> None:
    with server.client() as http:
        token = obtain_tokens(http)["access_token"]
        raw = mcp_initialize(http, token)
        icons = raw["result"]["serverInfo"]["icons"]
        # data: URIs first, then the absolute URLs.
        assert [i["mimeType"] for i in icons] == [
            "image/png",
            "image/svg+xml",
            "image/svg+xml",
            "image/png",
        ]
        assert [i["sizes"] for i in icons] == [["192x192"], ["any"], ["any"], ["192x192"]]
        assert icons[2]["src"] == f"https://{PUBLIC_HOST}/favicon.svg"
        assert icons[3]["src"] == f"https://{PUBLIC_HOST}/icon-192.png"
        # Decoded data URIs are byte-identical to what the public routes serve.
        png = _decode(icons[0]["src"], "image/png")
        svg = _decode(icons[1]["src"], "image/svg+xml")
        assert png == http.get("/icon-192.png").content == (STATIC / "icon-192.png").read_bytes()
        assert svg == http.get("/favicon.svg").content == (STATIC / "favicon.svg").read_bytes()
    # The initialize response stays small (one 192 px PNG + the SVG, base64).
    assert len(json.dumps(raw)) < 16_000


def test_stdio_build_has_data_uri_icons_only() -> None:
    fastmcp = build_server()
    icons = fastmcp._mcp_server.create_initialization_options().icons
    assert icons is not None
    assert [i.mimeType for i in icons] == ["image/png", "image/svg+xml"]
    assert [i.sizes for i in icons] == [["192x192"], ["any"]]
    assert all(str(i.src).startswith("data:") for i in icons)
    assert _decode(str(icons[0].src), "image/png") == (STATIC / "icon-192.png").read_bytes()
    assert _decode(str(icons[1].src), "image/svg+xml") == (STATIC / "favicon.svg").read_bytes()


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("make_icons", ROOT / "scripts" / "make_icons.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _idat(png: bytes) -> tuple[bytes, bytes]:
    """(IHDR bytes, decompressed pixel data): independent of the zlib build."""
    pos, ihdr, data = 8, b"", b""
    while pos < len(png):
        n = int.from_bytes(png[pos : pos + 4], "big")
        tag, body = png[pos + 4 : pos + 8], png[pos + 8 : pos + 8 + n]
        if tag == b"IHDR":
            ihdr = body
        elif tag == b"IDAT":
            data += body
        pos += 12 + n
    return ihdr, zlib.decompress(data)


def test_committed_icons_match_the_generator() -> None:
    built = _generator().build()
    assert set(built) == {n for _, n in ICON_ROUTES.values() if n != "favicon.svg"}
    for name, data in built.items():
        committed = (STATIC / name).read_bytes()
        assert data == committed or _same_pixels(name, data, committed), name


def _ico_parts(ico: bytes) -> tuple[bytes, list[tuple[bytes, tuple[bytes, bytes]]]]:
    """Header and, per image, (directory entry without size/offset, decoded PNG)."""
    head, count = ico[:6], int.from_bytes(ico[4:6], "little")
    parts = []
    for i in range(count):
        entry = ico[6 + 16 * i : 22 + 16 * i]
        length, offset = (
            int.from_bytes(entry[8:12], "little"),
            int.from_bytes(entry[12:16], "little"),
        )
        parts.append((entry[:8], _idat(ico[offset : offset + length])))
    return head, parts


def _same_pixels(name: str, a: bytes, b: bytes) -> bool:
    if name.endswith(".png"):
        return _idat(a) == _idat(b)
    return name.endswith(".ico") and _ico_parts(a) == _ico_parts(b)


def test_generator_is_deterministic() -> None:
    gen = _generator()
    assert gen.png(32) == gen.png(32)
    assert gen.ico((16, 32, 48)) == gen.ico((16, 32, 48))


def test_ico_container_is_valid() -> None:
    ico = (STATIC / "favicon.ico").read_bytes()
    reserved, kind, count = (
        int.from_bytes(ico[0:2], "little"),
        int.from_bytes(ico[2:4], "little"),
        int.from_bytes(ico[4:6], "little"),
    )
    assert (reserved, kind, count) == (0, 1, 3)
    expected_offset = 6 + 16 * count
    for i, size in enumerate((16, 32, 48)):
        entry = ico[6 + 16 * i : 22 + 16 * i]
        assert entry[0] == size and entry[1] == size
        length, offset = (
            int.from_bytes(entry[8:12], "little"),
            int.from_bytes(entry[12:16], "little"),
        )
        assert offset == expected_offset  # contiguous, right after the directory
        png = ico[offset : offset + length]
        assert png.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82")
        expected_offset += length
        assert png.startswith(b"\x89PNG\r\n\x1a\n")
        assert int.from_bytes(_idat(png)[0][0:4], "big") == size
    assert expected_offset == len(ico)  # the last entry ends exactly at EOF
