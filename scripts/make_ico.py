"""Значок RCF: печать — кольцо #2F55C8 и буква R на белом. → ui/assets/icon.ico"""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

out = Path(__file__).resolve().parent.parent / "ui" / "assets"
S = 512
im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(im)
blue = (0x2F, 0x55, 0xC8, 255)
d.ellipse((16, 16, S - 16, S - 16), fill=(255, 255, 255, 255), outline=blue, width=44)
d.ellipse((92, 92, S - 92, S - 92), outline=blue, width=10)
font = ImageFont.truetype("arialbd.ttf", 270)
d.text((S / 2, S / 2), "R", font=font, fill=blue, anchor="mm")
sizes = (256, 48, 32, 24, 16)
im.save(out / "icon.ico", format="ICO", sizes=[(n, n) for n in sizes])
print("ok")
