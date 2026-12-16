#!/usr/bin/env python3
"""App icons and home glyphs of ZKNOX-HSS (a framed "H"), as GIF with a 2-colour palette. Needs Pillow."""
from PIL import Image, ImageDraw
import os

here = os.path.dirname(os.path.abspath(__file__))


def icon(size, path, invert=False, frame=True):
    fg, bg = (0, 255) if not invert else (255, 0)
    im = Image.new("L", (size, size), bg)
    d = ImageDraw.Draw(im)
    m = max(1, size // 14)
    if frame:
        d.rectangle([0, 0, size - 1, size - 1], outline=fg, width=m)
    x0, x1 = size * 3 // 10, size * 7 // 10 - 1
    y0, y1 = size * 1 // 4, size * 3 // 4 - 1
    w = max(1, size // 10)
    d.rectangle([x0, y0, x0 + w - 1, y1], fill=fg)
    d.rectangle([x1 - w + 1, y0, x1, y1], fill=fg)
    d.rectangle([x0, (y0 + y1) // 2 - w // 2, x1, (y0 + y1) // 2 - w // 2 + w - 1], fill=fg)
    im.convert("P", palette=Image.ADAPTIVE, colors=2).save(path)


root = os.path.join(here, "..")
icon(14, os.path.join(root, "icons", "hss_14px.gif"), invert=True)
icon(32, os.path.join(root, "icons", "hss_32px.gif"))
icon(40, os.path.join(root, "icons", "hss_40px.gif"))
icon(48, os.path.join(root, "icons", "hss_48px.gif"))
icon(14, os.path.join(root, "glyphs", "app_hss_14px.gif"), invert=True)
icon(64, os.path.join(root, "glyphs", "app_hss_64px.gif"))
print("ok")
