# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Renders the text of a console session as an animated GIF (a window with the command, then the output line by line).
Usage: python -I make-terminal-gif.py <session.txt> <out.gif> [seconds per line]
The first line of the session file is the command, the rest is the output as it was written. Needs Pillow."""
import sys
from PIL import Image, ImageDraw, ImageFont

W, H, PAD, FS = 1100, 620, 14, 17
BG, FG, DIM, ACC = (22, 24, 28), (220, 222, 226), (130, 136, 146), (120, 200, 140)


def main():
    src, dst = sys.argv[1], sys.argv[2]
    step = float(sys.argv[3]) if len(sys.argv) > 3 else 0.12
    lines = open(src, encoding='utf-8').read().splitlines()
    font = ImageFont.truetype('C:/Windows/Fonts/consola.ttf', FS)
    lh = FS + 5
    rows = (H - 2 * PAD) // lh
    frames, durs = [], []

    def draw(shown):
        im = Image.new('RGB', (W, H), BG)
        d = ImageDraw.Draw(im)
        for i, t in enumerate(shown[-rows:]):
            col = ACC if t.startswith('> ') else (DIM if t.startswith('  wrote') else FG)
            d.text((PAD, PAD + i * lh), t[:128], font=font, fill=col)
        return im

    cmd = '> ' + lines[0]
    for n in range(1, len(cmd) + 1, 3):
        frames.append(draw([cmd[:n]])); durs.append(40)
    shown = [cmd]
    for t in lines[1:]:
        shown.append(t)
        frames.append(draw(shown)); durs.append(int(step * 1000))
    durs[-1] = 4000
    frames[0].save(dst, save_all=True, append_images=frames[1:], duration=durs, loop=0, optimize=True)
    print(len(frames), 'frames')


main()
