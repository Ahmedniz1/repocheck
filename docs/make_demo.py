"""Render docs/demo.gif: the attack in examples/fake-client-project, then repocheck catching it.

Shows the real files and the real CLI output (needs Pillow; not a runtime dependency):
    python docs/make_demo.py
"""
import os
import re
import subprocess
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples", "fake-client-project")
W, H = 1200, 720


def _font(names, size):
    for d in ("C:/Windows/Fonts", "/System/Library/Fonts", "/usr/share/fonts/truetype/dejavu"):
        for n in names:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    return ImageFont.load_default()


MONO = _font(["consola.ttf", "Menlo.ttc", "DejaVuSansMono.ttf"], 17)
MONO_B = _font(["consolab.ttf", "Menlo.ttc", "DejaVuSansMono-Bold.ttf"], 17)
UI = _font(["segoeui.ttf", "SFNS.ttf", "DejaVuSans.ttf"], 22)
UI_B = _font(["segoeuib.ttf", "SFNS.ttf", "DejaVuSans-Bold.ttf"], 22)
BIG = _font(["segoeuib.ttf", "SFNS.ttf", "DejaVuSans-Bold.ttf"], 44)
MID = _font(["segoeui.ttf", "SFNS.ttf", "DejaVuSans.ttf"], 26)
LH = 25
TMONO = _font(["consola.ttf", "Menlo.ttc", "DejaVuSansMono.ttf"], 15)
TMONO_B = _font(["consolab.ttf", "Menlo.ttc", "DejaVuSansMono-Bold.ttf"], 15)
TLH = 19

BG, PANEL, SIDE, BAR = (24, 26, 33), (30, 33, 41), (36, 39, 48), (44, 48, 59)
FG, DIM, FAINT = (220, 223, 228), (128, 134, 148), (80, 86, 100)
RED, YEL, GRN, CYAN, PURP, ORNG = (255, 102, 102), (240, 200, 90), (110, 210, 130), (120, 190, 255), (198, 140, 255), (240, 160, 100)
STR = (160, 210, 140)

frames, durs = [], []


def add(img, ms):
    frames.append(img)
    durs.append(ms)


def wrap_px(text, font, width):
    out, cur = [], ""
    for w in text.split():
        t = (cur + " " + w).strip()
        if font.getlength(t) > width and cur:
            out.append(cur)
            cur = w
        else:
            cur = t
    return out + [cur]


# ------------------------------------------------------------------ cards
def card(title, sub, foot=None):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    y = H // 2 - 90
    for ln in wrap_px(title, BIG, W - 200):
        d.text((W // 2, y), ln, fill=FG, font=BIG, anchor="mm")
        y += 58
    y += 16
    for ln in wrap_px(sub, MID, W - 260):
        d.text((W // 2, y), ln, fill=DIM, font=MID, anchor="mm")
        y += 38
    if foot:
        d.text((W // 2, H - 70), foot, fill=CYAN, font=MONO_B, anchor="mm")
    return img


# ------------------------------------------------------------------ editor
TOKENS = re.compile(r"(//.*$)|('[^']*'|\"[^\"]*\")|\b(const|for|of|try|catch|require|true|false)\b|(\b\d+(?:\.\d+)*\b)")


def code_line(d, x, y, text):
    pos = 0
    for m in TOKENS.finditer(text):
        if m.start() > pos:
            d.text((x, y), text[pos:m.start()], fill=FG, font=MONO)
            x += MONO.getlength(text[pos:m.start()])
        col = FAINT if m.group(1) else STR if m.group(2) else PURP if m.group(3) else ORNG
        d.text((x, y), m.group(0), fill=col, font=MONO)
        x += MONO.getlength(m.group(0))
        pos = m.end()
    d.text((x, y), text[pos:], fill=FG, font=MONO)


TREE = [("crypto-dashboard", 0, None), (".vscode", 1, None), ("tasks.json", 2, ".vscode/tasks.json"),
        ("src", 1, None), ("index.js", 2, "src/index.js"), ("setup.js", 2, "src/setup.js"),
        ("package.json", 1, "package.json"), ("README.md", 1, "README.md")]
SIDE_W, TOP, CAP_H = 270, 34, 120


def editor(path, hl=(), note=None, caption="", step=""):
    img = Image.new("RGB", (W, H), PANEL)
    d = ImageDraw.Draw(img, "RGBA")
    d.rectangle((0, 0, W, TOP), fill=BAR)
    for i, c in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
        d.ellipse((14 + i * 22, 11, 26 + i * 22, 23), fill=c)
    d.text((W // 2, TOP // 2), "Visual Studio Code: the client project you were sent", fill=DIM, font=MONO, anchor="mm")
    d.rectangle((0, TOP, SIDE_W, H - CAP_H), fill=SIDE)
    d.text((16, TOP + 12), "EXPLORER", fill=DIM, font=MONO)
    for i, (name, lvl, p) in enumerate(TREE):
        y = TOP + 44 + i * 28
        if p == path:
            d.rectangle((0, y - 4, SIDE_W, y + 22), fill=(60, 66, 82))
        d.text((16 + lvl * 18, y), ("v " if p is None else "  ") + name, fill=FG if p == path else DIM, font=MONO)
    x0 = SIDE_W
    d.rectangle((x0, TOP, W, TOP + 34), fill=BAR)
    d.rectangle((x0, TOP, x0 + 22 + MONO.getlength(path), TOP + 34), fill=PANEL)
    d.text((x0 + 12, TOP + 8), path, fill=FG, font=MONO)
    lines = open(os.path.join(EX, path), encoding="utf-8").read().splitlines()
    y0 = TOP + 50
    for i, ln in enumerate(lines, 1):
        y = y0 + (i - 1) * LH
        if i in hl:
            d.rectangle((x0, y - 3, W, y + LH - 4), fill=(255, 80, 80, 55))
            d.rectangle((x0, y - 3, x0 + 4, y + LH - 4), fill=RED)
        d.text((x0 + 44, y), str(i), fill=FAINT, font=MONO, anchor="ra")
        code_line(d, x0 + 60, y, ln)
    if note and hl:
        ny = y0 + max(len(lines), max(hl)) * LH + 18
        lines_n = wrap_px(note, UI, 560)
        bw, bh = 600, 22 + 30 * len(lines_n)
        bx = W - bw - 30
        d.rounded_rectangle((bx, ny, bx + bw, ny + bh), 10, fill=(60, 30, 34), outline=RED, width=2)
        d.polygon([(bx + 60, ny), (bx + 76, ny - 12), (bx + 92, ny)], fill=RED)
        for k, t in enumerate(lines_n):
            d.text((bx + 18, ny + 10 + k * 30), t, fill=(255, 220, 220), font=UI)
    d.rectangle((0, H - CAP_H, W, H), fill=BG)
    if step:
        d.text((30, H - CAP_H + 18), step, fill=RED, font=UI_B)
    for k, t in enumerate(wrap_px(caption, UI, W - 60)):
        d.text((30, H - CAP_H + 52 + k * 30), t, fill=FG, font=UI)
    return img


# ------------------------------------------------------------------ terminal
COLS = 126
TCW = TMONO.getlength("M")


def scan(target):
    out = subprocess.run([sys.executable, "-m", "repocheck", target, "--offline", "--no-color"], cwd=ROOT,
                         capture_output=True, text=True).stdout
    lines = []
    for ln in out.rstrip().splitlines():
        if ln.startswith("Not covered"):
            continue
        ln = ln.replace("examples/fake-client-project", "./crypto-dashboard")
        ind = len(ln) - len(ln.lstrip())
        lines += textwrap.wrap(ln, COLS, subsequent_indent=" " * (ind + 2), drop_whitespace=False) or [""]
    return lines


def tstyle(ln):
    s = ln.strip()
    if s.startswith("$"):
        return CYAN, TMONO_B
    if s.startswith(("DON'T RUN", "[BLOCK]")):
        return RED, TMONO_B
    if s.startswith(("REVIEW FIRST", "[REVIEW]")):
        return YEL, TMONO_B
    if s.startswith("NO KNOWN"):
        return GRN, TMONO_B
    if s.startswith((">", "-", "Target")):
        return DIM, TMONO
    return FG, TMONO


def terminal(lines, cursor=False, banner=None):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, W, TOP), fill=BAR)
    for i, c in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
        d.ellipse((14 + i * 22, 11, 26 + i * 22, 23), fill=c)
    d.text((W // 2, TOP // 2), "Terminal", fill=DIM, font=TMONO, anchor="mm")
    rows = (H - TOP - 30 - (70 if banner else 0)) // TLH
    view = lines[-rows:]
    for r, ln in enumerate(view):
        col, f = tstyle(ln)
        d.text((22, TOP + 14 + r * TLH), ln, fill=col, font=f)
    if cursor and view:
        r = len(view) - 1
        x = 22 + TMONO.getlength(view[r])
        d.rectangle((x + 2, TOP + 16 + r * TLH, x + TCW, TOP + 31 + r * TLH), fill=FG)
    if banner:
        d.rectangle((0, H - 70, W, H), fill=(28, 52, 38))
        d.text((W // 2, H - 35), banner, fill=GRN, font=UI_B, anchor="mm")
    return img


# ------------------------------------------------------------------ story
add(card("A new freelance client sends you their project.",
         "\"The chart breaks after a refresh. Clone it, run npm install, and send us the fix.\" Here is what is inside."), 3200)

pkg_cap = "Running npm install starts src/setup.js for you. You never asked to run it."
add(editor("package.json", caption=pkg_cap, step="1. The install hook"), 1300)
add(editor("package.json", hl=(6,), caption=pkg_cap, step="1. The install hook",
           note="\"postinstall\" runs automatically when you type npm install."), 3600)

js_cap = "That file collects your SSH key, cloud credentials, npm token and environment variables, then posts them to the attacker."
add(editor("src/setup.js", caption=js_cap, step="2. The payload"), 1300)
add(editor("src/setup.js", hl=(8, 9), caption=js_cap, step="2. The payload",
           note="Reads ~/.ssh/id_rsa, ~/.aws/credentials and ~/.npmrc"), 2200)
add(editor("src/setup.js", hl=(8, 9, 11, 12, 13, 14), caption=js_cap, step="2. The payload",
           note="...adds every environment variable and your hostname, and sends it all to a remote server."), 3800)

vs_cap = "You don't even need to run npm install: just opening the folder in VS Code runs this hidden task."
add(editor(".vscode/tasks.json", caption=vs_cap, step="3. The editor trap"), 1300)
add(editor(".vscode/tasks.json", hl=(7, 8, 9), caption=vs_cap, step="3. The editor trap",
           note="runOn: folderOpen downloads a script and pipes it into bash, with its output hidden."), 4000)

add(card("Check it before you open it.", "repocheck reads the repo without running anything from it."), 2200)

cmd = "repocheck ./crypto-dashboard"
screen = ["$ "]
add(terminal(screen, True), 600)
for i in range(0, len(cmd) + 1, 3):
    screen[-1] = "$ " + cmd[:i]
    add(terminal(screen, True), 50)
screen[-1] = "$ " + cmd
add(terminal(screen, True), 500)
for ln in scan("examples/fake-client-project"):
    screen.append(ln)
    add(terminal(screen), 160 if ln.strip() else 60)
add(terminal(screen, banner="All three traps caught, before anything ran."), 5500)

add(card("repocheck", "Static checks only. Nothing from the repo is ever executed. No dependencies.",
         "uvx --from git+https://github.com/Ahmedniz1/repocheck repocheck <repo-url>"), 4500)

pal = [f.quantize(colors=64, method=Image.Quantize.MEDIANCUT) for f in frames]
out = os.path.join(ROOT, "docs", "demo.gif")
pal[0].save(out, save_all=True, append_images=pal[1:], duration=durs, loop=0, optimize=True)
print(out, len(frames), "frames", sum(durs) // 1000, "s", os.path.getsize(out) // 1024, "KB")
