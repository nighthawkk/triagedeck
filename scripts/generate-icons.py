#!/usr/bin/env python3
"""Generate crisp PNG icons for TriageDeck (16, 32, 48, 128) using Pillow."""

from pathlib import Path
from PIL import Image, ImageDraw

OUT_DIR = Path(__file__).resolve().parent.parent / "extension" / "icons"
STORE_ICON_PATH = Path(__file__).resolve().parent.parent / "store" / "cws-assets" / "store-icon-128x128.png"
SIZES = [16, 32, 48, 128]


def _draw_emblem(draw: ImageDraw.ImageDraw, cx: float, cy: float, art_w: float, scale: int, outline_col) -> None:
    radius = int(art_w * 0.22)
    half = art_w / 2
    draw.rounded_rectangle(
        [cx - half, cy - half, cx + half - 1, cy + half - 1],
        radius=radius,
        fill=(11, 16, 27, 255),
        outline=outline_col,
        width=max(2, scale),
    )

    ring_r = art_w * 0.34
    ring_w = max(2, int(art_w * 0.055))
    draw.ellipse(
        [cx - ring_r, cy - ring_r, cx + ring_r, cy + ring_r],
        outline=(34, 211, 238, 225),
        width=ring_w,
    )

    shield_r = art_w * 0.21
    shield_pts = [
        (cx, cy - shield_r),
        (cx + shield_r * 0.88, cy - shield_r * 0.35),
        (cx + shield_r * 0.72, cy + shield_r * 0.55),
        (cx, cy + shield_r),
        (cx - shield_r * 0.72, cy + shield_r * 0.55),
        (cx - shield_r * 0.88, cy - shield_r * 0.35),
    ]
    draw.polygon(shield_pts, fill=(16, 185, 129, 75), outline=(52, 211, 153, 255))

    tick_inner = art_w * 0.24
    tick_outer = art_w * 0.42
    tick_w = max(2, int(art_w * 0.055))
    cyan = (34, 211, 238, 255)
    draw.line([(cx, cy - tick_outer), (cx, cy - tick_inner)], fill=cyan, width=tick_w)
    draw.line([(cx, cy + tick_inner), (cx, cy + tick_outer)], fill=cyan, width=tick_w)
    draw.line([(cx - tick_outer, cy), (cx - tick_inner, cy)], fill=cyan, width=tick_w)
    draw.line([(cx + tick_inner, cy), (cx + tick_outer, cy)], fill=cyan, width=tick_w)

    dot_r = art_w * 0.065
    draw.ellipse(
        [cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r],
        fill=(52, 211, 153, 255),
    )


def draw_icon(size: int) -> Image.Image:
    scale = 4
    w = size * scale
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(1, int(w * 0.04))
    art_w = w - 2 * pad
    _draw_emblem(draw, w / 2, w / 2, art_w, scale, outline_col=(30, 41, 59, 255))
    return img.resize((size, size), Image.Resampling.LANCZOS)


def draw_store_icon_128() -> Image.Image:
    """Chrome Web Store 128x128 Store Icon: centered 96x96 artwork + 16px transparent padding per side."""
    scale = 4
    size = 128
    w = size * scale
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    art_w = 96 * scale
    _draw_emblem(draw, w / 2, w / 2, art_w, scale, outline_col=(51, 65, 85, 255))
    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for sz in SIZES:
        out_path = OUT_DIR / f"icon-{sz}.png"
        icon = draw_icon(sz)
        icon.save(out_path, format="PNG")
        print(f"Generated {out_path} ({sz}x{sz})")

    STORE_ICON_PATH.parent.mkdir(parents=True, exist_ok=True)
    store_icon = draw_store_icon_128()
    store_icon.save(STORE_ICON_PATH, format="PNG")
    print(f"Generated {STORE_ICON_PATH} (128x128 store icon: 96x96 artwork + 16px padding)")


if __name__ == "__main__":
    main()
