"""Render docs/demo.gif: a terminal recording of repocheck scanning the two inert example repos.

Runs the real CLI on examples/ and animates its output (needs Pillow; not a runtime dependency).
    python docs/make_demo.py
"""
import os
import subprocess
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONT = next((f for f in ("C:/Windows/Fonts/consola.ttf", "/System/Library/Fonts/Menlo.ttc",
                         "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf") if os.path.exists(f)), None)
SIZE, COLS, ROWS = 17, 104, 34
font = ImageFont.truetype(FONT, SIZE) if FONT else ImageFont.load_default()
bold = ImageFont.truetype(FONT.replace("consola", "consolab"), SIZE) if FONT and "consola" in FONT else font
CW = round(font.getlength("M"))
LH = SIZE + 6
W, H = CW * COLS + 40, LH * ROWS + 64
BG, FG, DIM = (24, 26, 33), (220, 223, 228), (128, 134, 148)
RED, YEL, GRN, CYAN = (255, 102, 102), (240, 200, 90), (110, 210, 130), (120, 190, 255)


def run(target):
    out = subprocess.run([sys.executable, "-m", "repocheck", target, "--offline", "--no-color"], cwd=ROOT,
                         capture_output=True, text=True).stdout
    lines = []
    for ln in out.rstrip().splitlines():
        if ln.startswith("Not covered"):
            continue
        ind = len(ln) - len(ln.lstrip())
        lines += textwrap.wrap(ln, COLS, subsequent_indent=" " * (ind + 2), drop_whitespace=False) or [""]
    return lines


def style(ln):
    s = ln.strip()
    if s.startswith("$"):
        return CYAN, bold
    if s.startswith("DON'T RUN") or s.startswith("[BLOCK]"):
        return RED, bold
    if s.startswith("REVIEW FIRST") or s.startswith("[REVIEW]"):
        return YEL, bold
    if s.startswith("NO KNOWN RED FLAGS"):
        return GRN, bold
    if s.startswith(">") or s.startswith("-") or s.startswith("Target"):
        return DIM, font
    return FG, font


def frame(lines, cursor=False):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, W - 1, 30), 8, fill=(38, 41, 51))
    for i, c in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
        d.ellipse((14 + i * 22, 9, 26 + i * 22, 21), fill=c)
    d.text((W // 2 - 60, 7), "repocheck demo", fill=DIM, font=font)
    view = lines[-(ROWS):]
    for r, ln in enumerate(view):
        col, f = style(ln)
        d.text((20, 44 + r * LH), ln, fill=col, font=f)
    if cursor:
        r = len(view) - 1
        x = 20 + round(font.getlength(view[r])) if view else 20
        d.rectangle((x + 2, 46 + r * LH, x + CW, 44 + r * LH + SIZE), fill=FG)
    return img


frames, durs = [], []


def add(img, ms):
    frames.append(img)
    durs.append(ms)


screen = []
for cmd, target, note in [("repocheck ./crypto-dashboard-take-home", "examples/fake-take-home",
                           "# a 'take-home task' from a recruiter. Check it before opening it:"),
                          ("repocheck ./todo-app", "examples/clean-app", "# and a normal project:")]:
    screen = [note]
    screen.append("$ ")
    add(frame(screen, True), 700)
    for i in range(0, len(cmd) + 1, 2):
        screen[-1] = "$ " + cmd[:i]
        add(frame(screen, True), 45)
    screen[-1] = "$ " + cmd
    add(frame(screen, True), 500)
    out = [ln.replace("examples/fake-take-home", "./crypto-dashboard-take-home").replace("examples/clean-app", "./todo-app")
           for ln in run(target)]
    for ln in out:
        screen.append(ln)
        add(frame(screen), 140 if ln.strip() else 60)
    add(frame(screen), 4500)


pal = [f.quantize(colors=32, method=Image.Quantize.MEDIANCUT) for f in frames]
out = os.path.join(ROOT, "docs", "demo.gif")
pal[0].save(out, save_all=True, append_images=pal[1:], duration=durs, loop=0, optimize=True)
print(out, len(frames), "frames", os.path.getsize(out) // 1024, "KB")
