"""Draws every Cordon icon. Run from the repository root: python assets/make_icons.py"""
import re
import subprocess

from PIL import Image, ImageDraw

S = 4096
FILES = subprocess.check_output(
    ["git", "ls-files", "assets", "apps/web/public"], text=True
).split()


def draw(background, inset, radius):
    """An open ring with a gate across its opening, on a 64-unit grid."""
    image = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)
    pad = int(S * inset)
    pen.rounded_rectangle((pad, pad, S - pad, S - pad), int(S * radius), fill=background)
    unit = (S - 2 * pad) / 64

    def box(x0, y0, x1, y1):
        return tuple(pad + v * unit for v in (x0, y0, x1, y1))

    pen.arc(box(12, 13, 50, 51), 50, 310, fill="white", width=int(7 * unit))
    pen.rounded_rectangle(box(45, 20, 52, 44), 1.5 * unit, fill="#5eead4")
    return image


for path in FILES:
    size = re.search(r"-(\d{2,4})(?:x\d+)?\.png$", path)
    if not (size or path.endswith(".ico") or path.endswith("apple-touch-icon.png")):
        continue
    colour = "#1e3a8a" if "/dev/" in path or "public" in path else "#0b1220"
    full_bleed = re.search(r"ios|universal|apple", path)
    icon = draw(colour, 0 if full_bleed else 0.02, 0 if full_bleed else 0.2)
    if path.endswith(".ico"):
        icon.resize((256, 256), Image.LANCZOS).save(
            path, sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)]
        )
    else:
        edge = int(size[1]) if size else 180
        icon.resize((edge, edge), Image.LANCZOS).save(path, optimize=True)
