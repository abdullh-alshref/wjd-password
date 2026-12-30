#!/usr/bin/env python3
"""Generate the deterministic wjd password seal icons.

The output location and filenames are fixed to `extension/icons/`. The script
accepts no path arguments, reads no environment variables, performs no network
requests, and refuses to write outside its fixed output directory.
"""

from __future__ import annotations

import math
import os
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ICON_DIR = ROOT / "extension" / "icons"
ICON_NAMES = ("icon.svg", "icon16.png", "icon32.png", "icon48.png", "icon128.png")
SIZES = (16, 32, 48, 128)

OBSIDIAN = (11, 13, 12)  # #0b0d0c
FOREST = (15, 36, 27)  # #0f241b
BROWN = (92, 58, 33)  # #5c3a21
COPPER = (199, 154, 99)  # #c79a63
BRASS = (214, 179, 124)  # #d6b37c

SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <rect x="3" y="3" width="122" height="122" rx="27" fill="#0b0d0c"/>
  <rect x="10" y="10" width="108" height="108" rx="22" fill="#5c3a21"/>
  <rect x="21" y="21" width="86" height="86" rx="16" fill="#c79a63"/>
  <rect x="24" y="24" width="80" height="80" rx="13" fill="#0f241b"/>
  <g fill="#d6b37c">
    <rect x="40" y="40" width="48" height="48" rx="3"/>
    <rect x="40" y="40" width="48" height="48" rx="3" transform="rotate(45 64 64)"/>
  </g>
  <g fill="#0b0d0c">
    <circle cx="64" cy="56" r="8.5"/>
    <path d="M59.5 60h9L72 84H56z"/>
  </g>
</svg>
"""


def in_rounded_rect(
    x: float,
    y: float,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    radius: float,
) -> bool:
    cx = (x0 + x1) / 2.0
    cy = (y0 + y1) / 2.0
    hx = (x1 - x0) / 2.0
    hy = (y1 - y0) / 2.0
    r = min(radius, hx, hy)
    qx = abs(x - cx) - (hx - r)
    qy = abs(y - cy) - (hy - r)
    if qx <= 0.0 and qy <= 0.0:
        return True
    dx = max(qx, 0.0)
    dy = max(qy, 0.0)
    return dx * dx + dy * dy <= r * r


def unrotate(x: float, y: float, cx: float, cy: float, angle: float) -> tuple[float, float]:
    dx = x - cx
    dy = y - cy
    ca = math.cos(-angle)
    sa = math.sin(-angle)
    return cx + dx * ca - dy * sa, cy + dx * sa + dy * ca


def in_star(x: float, y: float) -> bool:
    if in_rounded_rect(x, y, 40.0, 40.0, 88.0, 88.0, 3.0):
        return True
    rx, ry = unrotate(x, y, 64.0, 64.0, math.pi / 4.0)
    return in_rounded_rect(rx, ry, 40.0, 40.0, 88.0, 88.0, 3.0)


def in_keyhole(x: float, y: float) -> bool:
    dx = x - 64.0
    dy = y - 56.0
    if dx * dx + dy * dy <= 8.5 * 8.5:
        return True
    if 60.0 <= y <= 84.0:
        progress = (y - 60.0) / 24.0
        left = 59.5 - 3.5 * progress
        right = 68.5 + 3.5 * progress
        return left <= x <= right
    return False


def sample_color(x: float, y: float) -> tuple[int, int, int] | None:
    if not in_rounded_rect(x, y, 3.0, 3.0, 125.0, 125.0, 27.0):
        return None
    color = OBSIDIAN
    if in_rounded_rect(x, y, 10.0, 10.0, 118.0, 118.0, 22.0):
        color = BROWN
    if in_rounded_rect(x, y, 21.0, 21.0, 107.0, 107.0, 16.0):
        color = COPPER
    if in_rounded_rect(x, y, 24.0, 24.0, 104.0, 104.0, 13.0):
        color = FOREST
    if in_star(x, y):
        color = BRASS
    if in_keyhole(x, y):
        color = OBSIDIAN
    return color


def render_rgba(size: int, supersample: int = 4) -> bytes:
    scale = size * supersample
    rows = bytearray()
    for py in range(size):
        rows.append(0)  # PNG filter type: None
        for px in range(size):
            red = green = blue = alpha = 0
            for sy in range(supersample):
                for sx in range(supersample):
                    sample_x = px * supersample + sx + 0.5
                    sample_y = py * supersample + sy + 0.5
                    x = sample_x * 128.0 / scale
                    y = sample_y * 128.0 / scale
                    color = sample_color(x, y)
                    if color is not None:
                        red += color[0]
                        green += color[1]
                        blue += color[2]
                        alpha += 255
            count = supersample * supersample
            if alpha == 0:
                rows.extend((0, 0, 0, 0))
            else:
                opaque = alpha // 255
                rows.extend(
                    (
                        round(red / opaque),
                        round(green / opaque),
                        round(blue / opaque),
                        round(alpha / count),
                    )
                )
    return bytes(rows)


def png_chunk(kind: bytes, data: bytes) -> bytes:
    checksum = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", checksum)


def png_bytes(size: int) -> bytes:
    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    pixels = render_rgba(size)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", header)
        + png_chunk(b"IDAT", zlib.compress(pixels, 9))
        + png_chunk(b"IEND", b"")
    )


def safe_output_path(name: str) -> Path:
    if name not in ICON_NAMES:
        raise ValueError("unexpected icon filename")
    expected_dir = ROOT / "extension" / "icons"
    if ICON_DIR != expected_dir:
        raise ValueError("unexpected icon directory")
    if ICON_DIR.is_symlink() or (ICON_DIR.exists() and not ICON_DIR.is_dir()):
        raise ValueError("refusing to use a symlinked icon directory")
    icon_dir = ICON_DIR.resolve()
    if icon_dir != expected_dir.resolve():
        raise ValueError("refusing to write outside extension/icons")
    path = icon_dir / name
    if path.is_symlink():
        raise ValueError("refusing to follow an icon symlink")
    if path.resolve().parent != icon_dir:
        raise ValueError("refusing to write outside extension/icons")
    return path


def safe_write(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o644)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    finally:
        os.close(descriptor)


def main() -> None:
    expected_dir = ROOT / "extension" / "icons"
    if ICON_DIR != expected_dir:
        raise ValueError("unexpected icon directory")
    if ICON_DIR.is_symlink():
        raise ValueError("refusing to use a symlinked icon directory")
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    if ICON_DIR.is_symlink() or not ICON_DIR.is_dir():
        raise ValueError("refusing to use a symlinked icon directory")
    safe_write(safe_output_path("icon.svg"), SVG.encode("utf-8"))
    for size in SIZES:
        safe_write(safe_output_path(f"icon{size}.png"), png_bytes(size))
    print(f"Wrote {len(ICON_NAMES)} icons to {ICON_DIR}")


if __name__ == "__main__":
    main()
