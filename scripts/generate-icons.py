#!/usr/bin/env python3
"""Generate crisp PNG icons for TriageDeck (16, 32, 48, 128) using Pillow."""

from pathlib import Path
from PIL import Image, ImageDraw

OUT_DIR = Path(__file__).resolve().parent.parent / "extension" / "icons"
SIZES = [16, 32, 48, 128]


def draw_icon(size: int) -> Image.Image:
    scale = 4
    w = size * scale
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Dark slate rounded square background
    pad = max(1, int(w * 0.04))
    radius = int(w * 0.22)
    draw.rounded_rectangle(
        [pad, pad, w - pad - 1, w - pad - 1],
        radius=radius,
        fill=(11, 16, 27, 255),
        outline=(30, 41, 59, 255),
        width=max(2, scale),
    )

    cx = w / 2
    cy = w / 2

    # Subtle outer radar ring
    ring_r = w * 0.34
    ring_w = max(2, int(w * 0.055))
    draw.ellipse(
        [cx - ring_r, cy - ring_r, cx + ring_r, cy + ring_r],
        outline=(34, 211, 238, 220),
        width=ring_w,
    )

    # Shield / hex diamond accent inside reticle
    shield_r = w * 0.21
    shield_pts = [
        (cx, cy - shield_r),
        (cx + shield_r * 0.88, cy - shield_r * 0.35),
        (cx + shield_r * 0.72, cy + shield_r * 0.55),
        (cx, cy + shield_r),
        (cx - shield_r * 0.72, cy + shield_r * 0.55),
        (cx - shield_r * 0.88, cy - shield_r * 0.35),
    ]
    draw.polygon(shield_pts, fill=(16, 185, 129, 70), outline=(52, 211, 153, 255))

    # Crosshair ticks (N, S, E, W)
    tick_inner = w * 0.24
    tick_outer = w * 0.42
    tick_w = max(2, int(w * 0.055))
    cyan = (34, 211, 238, 255)
    draw.line([(cx, cy - tick_outer), (cx, cy - tick_inner)], fill=cyan, width=tick_w)
    draw.line([(cx, cy + tick_inner), (cx, cy + tick_outer)], fill=cyan, width=tick_w)
    draw.line([(cx - tick_outer, cy), (cx - tick_inner, cy)], fill=cyan, width=tick_w)
    draw.line([(cx + tick_inner, cy), (cx + tick_outer, cy)], fill=cyan, width=tick_w)

    # Center target dot
    dot_r = w * 0.065
    draw.ellipse(
        [cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r],
        fill=(52, 211, 153, 255),
    )

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for sz in SIZES:
        out_path = OUT_DIR / f"icon-{sz}.png"
        icon = draw_icon(sz)
        icon.save(out_path, format="PNG")
        print(f"Generated {out_path} ({sz}x{sz})")


if __name__ == "__main__":
    main()
