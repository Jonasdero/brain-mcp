#!/usr/bin/env python3
"""Generate the raster icons from the shapes of favicon.svg. Pure standard library.

Run from the repository root (inside a container, see README "Icons"):

    python3 scripts/make_icons.py

Writes favicon.ico (16/32/48 PNG entries), apple-touch-icon.png (180),
icon-192.png and icon-512.png into src/brain_mcp/http/static/. The output is
deterministic; tests/test_icons.py regenerates it and compares.

The shapes mirror favicon.svg: three white nodes joined by three edges (a small
note graph) on a dark violet rounded square. Original artwork; no brand mark and
not the logo of any service. Anti-aliasing uses exact signed distances (one pixel
wide edge ramp).
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "src" / "brain_mcp" / "http" / "static"

BG = (0x2E, 0x1F, 0x5E)
FG = (0xFF, 0xFF, 0xFF)
# Geometry in a 64 x 64 box (same numbers as favicon.svg).
CORNER = 14.0
NODE_R = 5.5
EDGE_W = 3.0
NODES = [(20.0, 23.0), (45.0, 21.0), (33.0, 46.0)]
EDGES = [(0, 1), (0, 2), (1, 2)]


def _seg_dist(px: float, py: float, a: tuple[float, float], b: tuple[float, float]) -> float:
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    t = ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)
    t = max(0.0, min(1.0, t))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def _cov(sd_px: float) -> float:
    return max(0.0, min(1.0, 0.5 - sd_px))


def render(size: int) -> bytes:
    """RGBA rows (without filter bytes) of the icon at ``size`` pixels."""
    s = size / 64.0
    rows = bytearray()
    for y in range(size):
        rows.append(0)  # PNG filter type 0
        for x in range(size):
            px, py = (x + 0.5) / s, (y + 0.5) / s
            qx = abs(px - 32) - (32 - CORNER)
            qy = abs(py - 32) - (32 - CORNER)
            sd_box = math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - CORNER
            alpha = _cov(sd_box * s)
            if alpha == 0.0:
                rows += bytes(4)
                continue
            w = 0.0
            for nx, ny in NODES:
                sd_node = math.hypot(px - nx, py - ny) - NODE_R
                w = 1.0 - (1.0 - w) * (1.0 - _cov(sd_node * s))
            for a, b in EDGES:
                sd_edge = _seg_dist(px, py, NODES[a], NODES[b]) - EDGE_W / 2
                w = 1.0 - (1.0 - w) * (1.0 - _cov(sd_edge * s))
            rows += bytes(round(BG[i] * (1 - w) + FG[i] * w) for i in range(3))
            rows.append(round(alpha * 255))
    return bytes(rows)


def _chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


def png(size: int) -> bytes:
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(render(size), 9)
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def ico(sizes: tuple[int, ...]) -> bytes:
    images = [png(n) for n in sizes]
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    for n, img in zip(sizes, images, strict=True):
        entries += struct.pack("<BBBBHHII", n, n, 0, 0, 1, 32, len(img), offset)
        offset += len(img)
    return head + entries + b"".join(images)


def build() -> dict[str, bytes]:
    return {
        "favicon.ico": ico((16, 32, 48)),
        "apple-touch-icon.png": png(180),
        "icon-192.png": png(192),
        "icon-512.png": png(512),
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (OUT_DIR / name).write_bytes(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
