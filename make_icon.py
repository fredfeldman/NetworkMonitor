#!/usr/bin/env python3
"""
Draws the Network Devices icon (a white shield holding a small device network, on blue)
and writes netmon.ico (16-256 px) and netmon.png (256 px). Standard library only:
a tiny anti-aliased scanline rasterizer plus hand-rolled PNG/ICO encoders.

    python make_icon.py
"""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIZES = [16, 24, 32, 48, 64, 128, 256]
SUBROWS = 5  # vertical samples per pixel (horizontal coverage is exact)


def hex_rgb(h: str) -> tuple[float, float, float]:
    return tuple(int(h[i:i + 2], 16) / 255 for i in (1, 3, 5))


# ----------------------------------------------------------------------------- shapes (unit square)

def circle(cx, cy, r, n=64):
    return [(cx + r * math.cos(2 * math.pi * i / n), cy + r * math.sin(2 * math.pi * i / n)) for i in range(n)]


def rounded_rect(x0, y0, x1, y1, r, n=16):
    pts = []
    for cx, cy, a0 in ((x1 - r, y0 + r, -90), (x1 - r, y1 - r, 0), (x0 + r, y1 - r, 90), (x0 + r, y0 + r, 180)):
        for i in range(n + 1):
            a = math.radians(a0 + 90 * i / n)
            pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    return pts


def quad_bezier(p0, p1, p2, n=24):
    return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
             (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1])
            for t in (i / n for i in range(n + 1))]


def shield(small=False):
    left, right, top, shoulder, tip = (0.165, 0.835, 0.22, 0.47, 0.90) if small else (0.235, 0.765, 0.245, 0.47, 0.875)
    return ([(left, top), (0.5, 0.155), (right, top), (right, shoulder)]
            + quad_bezier((right, shoulder), (right, 0.76), (0.5, tip))[1:]
            + quad_bezier((0.5, tip), (left, 0.76), (left, shoulder))[1:])


def segment(x0, y0, x1, y1, w):
    dx, dy = x1 - x0, y1 - y0
    length = math.hypot(dx, dy)
    nx, ny = -dy / length * w / 2, dx / length * w / 2
    return [(x0 + nx, y0 + ny), (x1 + nx, y1 + ny), (x1 - nx, y1 - ny), (x0 - nx, y0 - ny)]


# ----------------------------------------------------------------------------- rasterizer

def coverage(poly, size):
    """Fraction of each pixel covered by the polygon (even-odd fill)."""
    pts = [(x * size, y * size) for x, y in poly]
    edges = [(pts[i], pts[(i + 1) % len(pts)]) for i in range(len(pts))]
    cov = [[0.0] * size for _ in range(size)]
    ymin = max(0, int(min(p[1] for p in pts)))
    ymax = min(size - 1, int(max(p[1] for p in pts)) + 1)
    for py in range(ymin, ymax + 1):
        row = cov[py]
        for j in range(SUBROWS):
            y = py + (j + 0.5) / SUBROWS
            xs = sorted(x0 + (y - y0) * (x1 - x0) / (y1 - y0)
                        for (x0, y0), (x1, y1) in edges if (y0 <= y < y1) or (y1 <= y < y0))
            for a, b in zip(xs[::2], xs[1::2]):
                a, b = max(a, 0.0), min(b, float(size))
                if b <= a:
                    continue
                ia, ib = int(a), min(int(b), size - 1)
                if ia == ib:
                    row[ia] += (b - a) / SUBROWS
                    continue
                row[ia] += (ia + 1 - a) / SUBROWS
                for i in range(ia + 1, ib):
                    row[i] += 1 / SUBROWS
                if ib < size:
                    row[ib] += (b - ib) / SUBROWS
    return cov


class Canvas:
    def __init__(self, size):
        self.size = size
        self.px = [[(0.0, 0.0, 0.0, 0.0)] * size for _ in range(size)]  # straight-alpha RGBA

    def fill(self, poly, color):
        """color: (r, g, b) or a function y(0..1) -> (r, g, b)."""
        cov = coverage(poly, self.size)
        for y in range(self.size):
            c = color((y + 0.5) / self.size) if callable(color) else color
            for x in range(self.size):
                a = min(cov[y][x], 1.0)
                if a <= 0:
                    continue
                r0, g0, b0, a0 = self.px[y][x]
                out = a + a0 * (1 - a)
                self.px[y][x] = tuple((c[k] * a + (r0, g0, b0)[k] * a0 * (1 - a)) / out for k in range(3)) + (out,)

    def png(self) -> bytes:
        raw = b"".join(b"\x00" + bytes(int(round(v * 255)) for p in row for v in p) for row in self.px)

        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.size, self.size, 8, 6, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


# ----------------------------------------------------------------------------- the icon

TOP, BOTTOM = hex_rgb("#3d82f5"), hex_rgb("#1b4cbf")
WHITE, NODE = (1.0, 1.0, 1.0), hex_rgb("#2160d6")


def draw(size: int) -> Canvas:
    cv = Canvas(size)
    small = size <= 24
    inset = 0.02 if small else 0.04
    cv.fill(rounded_rect(inset, inset, 1 - inset, 1 - inset, 0.22),
            lambda t: tuple(TOP[k] + (BOTTOM[k] - TOP[k]) * t for k in range(3)))
    cv.fill(shield(small), WHITE)

    # Hub-and-spoke "devices" inside the shield; bolder at tiny sizes so it stays legible.
    if small:
        hub, nodes = (0.5, 0.50), [(0.5, 0.30), (0.355, 0.64), (0.645, 0.64)]
        line_w, r_hub, r_node = 0.07, 0.10, 0.075
    else:
        hub, nodes = (0.5, 0.52), [(0.5, 0.315), (0.355, 0.645), (0.645, 0.645)]
        line_w, r_hub, r_node = 0.04, 0.078, 0.056
    for nx, ny in nodes:
        cv.fill(segment(hub[0], hub[1], nx, ny, line_w), NODE)
    for nx, ny in nodes:
        cv.fill(circle(nx, ny, r_node), NODE)
    cv.fill(circle(*hub, r_hub), NODE)
    return cv


def write_ico(pngs: list[tuple[int, bytes]], path: Path) -> None:
    header = struct.pack("<HHH", 0, 1, len(pngs))
    offset = len(header) + 16 * len(pngs)
    entries, blobs = b"", b""
    for size, data in pngs:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    path.write_bytes(header + entries + blobs)


def main():
    pngs = [(s, draw(s).png()) for s in SIZES]
    write_ico(pngs, HERE / "netmon.ico")
    (HERE / "netmon.png").write_bytes(pngs[-1][1])
    print(f"Wrote netmon.ico ({', '.join(map(str, SIZES))} px) and netmon.png")


if __name__ == "__main__":
    main()
