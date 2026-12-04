"""Draw the PacketLens app icon (assets/packetlens.ico and .png): a lens with a pulse, in pastels."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
S = 1024  # drawn large, then scaled down for each icon size


def draw() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((40, 40, S - 40, S - 40), radius=220, fill="#eceef3", outline="#d4d7de", width=14)
    cx, cy, r = 440, 440, 250
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill="#e4dcfb", outline="#2a2c33", width=64)
    d.line((cx + 190, cy + 190, 800, 800), fill="#2a2c33", width=96)
    d.ellipse((800 - 48, 800 - 48, 800 + 48, 800 + 48), fill="#2a2c33")
    pulse = [(270, 455), (360, 455), (405, 345), (480, 560), (525, 440), (610, 440)]
    d.line(pulse, fill="#6e58cc", width=46, joint="curve")
    for x, y in (pulse[0], pulse[-1]):
        d.ellipse((x - 23, y - 23, x + 23, y + 23), fill="#6e58cc")
    return img


def main() -> None:
    out = ROOT / "assets"
    out.mkdir(exist_ok=True)
    icon = draw()
    icon.resize((256, 256), Image.LANCZOS).save(out / "packetlens.png")
    icon.save(out / "packetlens.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("wrote assets/packetlens.ico and assets/packetlens.png")


if __name__ == "__main__":
    main()
