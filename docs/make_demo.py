"""Render the product demo: docs/demo.mp4 (1080p, with a generated soundtrack) and docs/demo.gif (README).

The story uses the real files in examples/fake-client-project and the real repocheck output.
The music and sound effects are synthesized here, so there is nothing to license.

    uvx --with pillow --with numpy --with imageio-ffmpeg python docs/make_demo.py
"""
import os
import re
import shutil
import subprocess
import sys
import textwrap
import wave

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples", "fake-client-project")
K = 1.5                      # layout is designed at 1280x720 and drawn at 1920x1080
W, H = 1920, 1080
FPS, SR = 30, 44100


def s(v):
    return round(v * K)


def _font(names, size):
    for d in ("C:/Windows/Fonts", "/System/Library/Fonts", "/usr/share/fonts/truetype/dejavu"):
        for n in names:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, s(size))
    return ImageFont.load_default()


MONO = _font(["consola.ttf", "Menlo.ttc", "DejaVuSansMono.ttf"], 17)
MONO_B = _font(["consolab.ttf", "Menlo.ttc", "DejaVuSansMono-Bold.ttf"], 17)
TMONO = _font(["consola.ttf", "Menlo.ttc", "DejaVuSansMono.ttf"], 15.5)
TMONO_B = _font(["consolab.ttf", "Menlo.ttc", "DejaVuSansMono-Bold.ttf"], 15.5)
UI = _font(["segoeui.ttf", "SFNS.ttf", "DejaVuSans.ttf"], 23)
UI_B = _font(["segoeuib.ttf", "SFNS.ttf", "DejaVuSans-Bold.ttf"], 23)
BIG = _font(["segoeuib.ttf", "SFNS.ttf", "DejaVuSans-Bold.ttf"], 46)
HUGE = _font(["segoeuib.ttf", "SFNS.ttf", "DejaVuSans-Bold.ttf"], 72)
MID = _font(["segoeui.ttf", "SFNS.ttf", "DejaVuSans.ttf"], 27)

BG, PANEL, SIDE, BAR = (24, 26, 33), (30, 33, 41), (36, 39, 48), (44, 48, 59)
FG, DIM, FAINT = (220, 223, 228), (128, 134, 148), (80, 86, 100)
RED, YEL, GRN, CYAN, PURP, ORNG = (255, 102, 102), (240, 200, 90), (110, 210, 130), (120, 190, 255), (198, 140, 255), (240, 160, 100)
STR = (160, 210, 140)


def wrap_px(text, font, width):
    out, cur = [], ""
    for w in text.split():
        t = (cur + " " + w).strip()
        if font.getlength(t) > s(width) and cur:
            out.append(cur)
            cur = w
        else:
            cur = t
    return out + [cur]


def chrome(d, title):
    d.rectangle((0, 0, W, s(34)), fill=BAR)
    for i, c in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
        d.ellipse((s(14 + i * 22), s(11), s(26 + i * 22), s(23)), fill=c)
    d.text((W // 2, s(17)), title, fill=DIM, font=MONO, anchor="mm")


# ------------------------------------------------------------------ cards
def card(title, sub="", foot=None, title_font=BIG):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    tl = wrap_px(title, title_font, 1100)
    sl = wrap_px(sub, MID, 1000) if sub else []
    th = title_font.size * 1.3
    y = H / 2 - (len(tl) * th + (len(sl) * s(40) + s(24) if sl else 0)) / 2 + th / 2 - (s(40) if foot else 0)
    for ln in tl:
        d.text((W // 2, y), ln, fill=FG, font=title_font, anchor="mm")
        y += th
    y += s(24) - th / 2 + s(20)
    for ln in sl:
        d.text((W // 2, y), ln, fill=DIM, font=MID, anchor="mm")
        y += s(40)
    if foot:
        fw = MONO_B.getlength(foot) + s(48)
        y += s(36)
        d.rounded_rectangle((W / 2 - fw / 2, y - s(26), W / 2 + fw / 2, y + s(26)), s(12), fill=PANEL, outline=FAINT, width=2)
        d.text((W // 2, y), foot, fill=CYAN, font=MONO_B, anchor="mm")
        d.text((W // 2, y + s(70)), "github.com/Ahmedniz1/repocheck", fill=DIM, font=UI, anchor="mm")
    return img


# ------------------------------------------------------------------ editor
TOKENS = re.compile(r"(//.*$)|('[^']*'|\"[^\"]*\")|\b(const|for|of|try|catch|require|true|false)\b|(\b\d+(?:\.\d+)*\b)")
TREE = [("crypto-dashboard", 0, None), (".vscode", 1, None), ("tasks.json", 2, ".vscode/tasks.json"),
        ("src", 1, None), ("index.js", 2, "src/index.js"), ("setup.js", 2, "src/setup.js"),
        ("package.json", 1, "package.json"), ("README.md", 1, "README.md")]
SIDE_W, TOP, CAP_H, LH = 270, 34, 120, 25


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


def editor(path, hl=(), note=None, caption="", step=""):
    img = Image.new("RGB", (W, H), PANEL)
    d = ImageDraw.Draw(img, "RGBA")
    chrome(d, "Visual Studio Code: the client project you were sent")
    d.rectangle((0, s(TOP), s(SIDE_W), H - s(CAP_H)), fill=SIDE)
    d.text((s(16), s(TOP + 12)), "EXPLORER", fill=DIM, font=MONO)
    for i, (name, lvl, p) in enumerate(TREE):
        y = s(TOP + 44 + i * 28)
        if p == path:
            d.rectangle((0, y - s(4), s(SIDE_W), y + s(22)), fill=(60, 66, 82))
        d.text((s(16 + lvl * 18), y), ("v " if p is None else "  ") + name, fill=FG if p == path else DIM, font=MONO)
    x0 = s(SIDE_W)
    d.rectangle((x0, s(TOP), W, s(TOP + 34)), fill=BAR)
    d.rectangle((x0, s(TOP), x0 + s(22) + MONO.getlength(path), s(TOP + 34)), fill=PANEL)
    d.text((x0 + s(12), s(TOP + 8)), path, fill=FG, font=MONO)
    lines = open(os.path.join(EX, path), encoding="utf-8").read().splitlines()
    y0 = s(TOP + 50)
    for i, ln in enumerate(lines, 1):
        y = y0 + (i - 1) * s(LH)
        if i in hl:
            d.rectangle((x0, y - s(3), W, y + s(LH - 4)), fill=(255, 80, 80, 55))
            d.rectangle((x0, y - s(3), x0 + s(4), y + s(LH - 4)), fill=RED)
        d.text((x0 + s(44), y), str(i), fill=FAINT, font=MONO, anchor="ra")
        code_line(d, x0 + s(60), y, ln)
    if note and hl:
        ny = y0 + max(len(lines), max(hl)) * s(LH) + s(18)
        nl = wrap_px(note, UI, 600)
        bw, bh = s(640), s(22 + 31 * len(nl))
        bx = W - bw - s(30)
        d.rounded_rectangle((bx, ny, bx + bw, ny + bh), s(10), fill=(60, 30, 34), outline=RED, width=3)
        d.polygon([(bx + s(60), ny), (bx + s(76), ny - s(12)), (bx + s(92), ny)], fill=RED)
        for k, t in enumerate(nl):
            d.text((bx + s(18), ny + s(10 + k * 31)), t, fill=(255, 220, 220), font=UI)
    d.rectangle((0, H - s(CAP_H), W, H), fill=BG)
    if step:
        d.text((s(30), H - s(CAP_H - 18)), step, fill=RED, font=UI_B)
    for k, t in enumerate(wrap_px(caption, UI, 1220)):
        d.text((s(30), H - s(CAP_H - 52) + k * s(30)), t, fill=FG, font=UI)
    return img


# ------------------------------------------------------------------ terminal
COLS, TLH = 124, 20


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
    t = ln.strip()
    if t.startswith("$"):
        return CYAN, TMONO_B
    if t.startswith(("DON'T RUN", "[BLOCK]")):
        return RED, TMONO_B
    if t.startswith(("REVIEW FIRST", "[REVIEW]")):
        return YEL, TMONO_B
    if t.startswith(">") or t.startswith("-") or t.startswith("Target"):
        return DIM, TMONO
    return FG, TMONO


def terminal(lines, cursor=False, banner=None):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    chrome(d, "Terminal")
    for r, ln in enumerate(lines):
        col, f = tstyle(ln)
        d.text((s(24), s(TOP + 16 + r * TLH)), ln, fill=col, font=f)
    if cursor and lines:
        r = len(lines) - 1
        x = s(24) + TMONO.getlength(lines[r])
        d.rectangle((x + s(2), s(TOP + 18 + r * TLH), x + TMONO.getlength("M"), s(TOP + 33 + r * TLH)), fill=FG)
    if banner:
        d.rectangle((0, H - s(74), W, H), fill=(28, 52, 38))
        d.text((W // 2, H - s(37)), banner, fill=GRN, font=_font(["segoeuib.ttf", "DejaVuSans-Bold.ttf"], 27), anchor="mm")
    return img


# ------------------------------------------------------------------ timeline
segs = []      # (image, seconds, crossfade seconds)
events = []    # (seconds, sound)
clock = 0.0


def add(img, sec, fade=0.0, sound=None):
    global clock
    if sound:
        events.append((clock, sound))
    segs.append((img, sec, fade))
    clock += sec


add(card("A new freelance client sends you their project."), 1.6, 0.6, "whoosh")
add(card("A new freelance client sends you their project.",
         "\"The chart breaks after a refresh. Clone it, run npm install, and send us the fix.\""), 3.4, 0.5)
add(card("Looks normal. Here is what is inside."), 2.0, 0.5, "whoosh")

cap = "Running npm install starts src/setup.js for you. You never asked to run it."
add(editor("package.json", caption=cap, step="1. The install hook"), 1.6, 0.5, "whoosh")
add(editor("package.json", hl=(6,), caption=cap, step="1. The install hook",
           note="\"postinstall\" runs automatically when you type npm install."), 3.8, 0.35, "hit")

cap = "That file collects your SSH key, cloud credentials, npm token and environment variables, then posts them to the attacker."
add(editor("src/setup.js", caption=cap, step="2. The payload"), 1.6, 0.5, "whoosh")
add(editor("src/setup.js", hl=(8, 9), caption=cap, step="2. The payload",
           note="Reads ~/.ssh/id_rsa, ~/.aws/credentials and ~/.npmrc"), 2.6, 0.35, "hit")
add(editor("src/setup.js", hl=(8, 9, 11, 12, 13, 14), caption=cap, step="2. The payload",
           note="...adds every environment variable and your hostname, and sends it all to a remote server."), 4.0, 0.35, "hit")

cap = "You don't even need to run npm install: just opening the folder in VS Code runs this hidden task."
add(editor(".vscode/tasks.json", caption=cap, step="3. The editor trap"), 1.6, 0.5, "whoosh")
add(editor(".vscode/tasks.json", hl=(7, 8, 9), caption=cap, step="3. The editor trap",
           note="runOn: folderOpen downloads a script and pipes it into bash, with its output hidden."), 4.2, 0.35, "hit")

BRIGHT = clock
add(card("Check it before you open it.", "repocheck reads the project without running anything from it."), 2.8, 0.6, "rise")

cmd = "repocheck ./crypto-dashboard"
add(terminal(["$ "], True), 0.7, 0.5, "whoosh")
for i in range(1, len(cmd) + 1):
    add(terminal(["$ " + cmd[:i]], True), 0.055, 0, "key")
add(terminal(["$ " + cmd], True), 0.45, 0, "enter")
screen = ["$ " + cmd]
for ln in scan("examples/fake-client-project"):
    screen.append(ln)
    add(terminal(screen), 0.09 if ln.strip() else 0.05, 0, "alert" if ln.startswith("DON'T RUN") else None)
add(terminal(screen), 0.8)
add(terminal(screen, banner="All three traps caught, before anything ran."), 4.8, 0.3, "success")
add(card("repocheck", "Check any repo or package before you open, install or run it. Static checks only: nothing from it is ever executed.",
         "uvx --from git+https://github.com/Ahmedniz1/repocheck repocheck <repo-url>", title_font=HUGE), 5.5, 0.6, "whoosh")
TOTAL = clock + 0.8


# ------------------------------------------------------------------ audio
def note_hz(n):
    return 440.0 * 2 ** ((n - 69) / 12)


def tone(freq, dur, harm=(1.0, 0.3, 0.12), detune=0.0):
    t = np.arange(int(dur * SR)) / SR
    out = sum(a * np.sin(2 * np.pi * freq * (k + 1) * (1 + detune) * t) for k, a in enumerate(harm))
    return out


def env(n, a, r, sustain=True):
    e = np.ones(n)
    na, nr = min(n, int(a * SR)), min(n, int(r * SR))
    e[:na] = np.linspace(0, 1, na)
    if nr:
        e[-nr:] *= np.linspace(1, 0, nr)
    return e


def place(buf, sig, at, pan=0.0):
    i = int(at * SR)
    j = min(len(buf), i + len(sig))
    if j <= i:
        return
    buf[i:j, 0] += sig[:j - i] * (1 - pan) / 2 * 2 ** 0.5
    buf[i:j, 1] += sig[:j - i] * (1 + pan) / 2 * 2 ** 0.5


rng = np.random.default_rng(7)
mix = np.zeros((int(TOTAL * SR), 2))
BEAT = 60 / 92
BAR = 4 * BEAT
DARK = [(57, [69, 72, 76]), (53, [69, 72, 77]), (50, [69, 74, 77]), (52, [68, 71, 76])]      # Am F Dm E
BRITE = [(48, [67, 72, 76]), (55, [67, 71, 74]), (57, [69, 72, 76]), (53, [69, 72, 77])]     # C G Am F
t, bar = 0.0, 0
while t < TOTAL:
    root, chord = (BRITE if t >= BRIGHT - 0.2 else DARK)[bar % 4]
    for k, n in enumerate(chord):                         # pad: soft, detuned, panned
        for det, pan in ((-0.0025, -0.6), (0.0025, 0.6)):
            sig = tone(note_hz(n - 12), BAR + 0.8, (1, 0.18, 0.05), det) * env(int((BAR + 0.8) * SR), 0.7, 0.9)
            place(mix, sig * 0.028, t, pan)
    for b in (0, 2):                                      # bass on beats 1 and 3
        sig = tone(note_hz(root - 12), BEAT * 1.6, (1, 0.25)) * np.exp(-np.arange(int(BEAT * 1.6 * SR)) / SR * 2.5)
        place(mix, sig * env(len(sig), 0.01, 0.1) * 0.11, t + b * BEAT)
    if t > 2.0:                                           # plucked arpeggio in eighths
        arp = chord + [chord[1] + 12]
        for e8 in range(8):
            n = arp[(e8 * 3 + bar) % len(arp)] + 12
            sig = tone(note_hz(n), 0.5, (1, 0.35, 0.1)) * np.exp(-np.arange(int(0.5 * SR)) / SR * 9)
            place(mix, sig * env(len(sig), 0.004, 0.05) * 0.022, t + e8 * BEAT / 2, 0.35 if e8 % 2 else -0.35)
        for off in range(4):                              # soft shaker on the off-beats
            nz = rng.standard_normal(int(0.05 * SR))
            nz = np.diff(nz, prepend=0) * np.exp(-np.arange(len(nz)) / SR * 90)
            place(mix, nz * 0.010, t + off * BEAT + BEAT / 2, 0.2)
    t += BAR
    bar += 1


def sfx(kind):
    n = lambda d: np.arange(int(d * SR)) / SR  # noqa: E731
    if kind == "key":
        nz = rng.standard_normal(int(0.018 * SR))
        return np.diff(nz, prepend=0) * np.exp(-n(0.018) * 260) * rng.uniform(0.05, 0.08)
    if kind == "enter":
        nz = rng.standard_normal(int(0.04 * SR))
        return np.diff(nz, prepend=0) * np.exp(-n(0.04) * 120) * 0.12
    if kind == "whoosh":
        nz = np.cumsum(rng.standard_normal(int(0.6 * SR)))
        nz -= np.convolve(nz, np.ones(400) / 400, "same")
        return nz / np.abs(nz).max() * np.sin(np.pi * n(0.6) / 0.6) ** 2 * 0.05
    if kind == "hit":
        tt = n(0.5)
        return np.sin(2 * np.pi * (70 + 60 * np.exp(-tt * 20)) * tt) * np.exp(-tt * 7) * 0.30
    if kind == "alert":
        a = tone(880, 0.16, (1, 0.2)) * env(int(0.16 * SR), 0.005, 0.04)
        b = tone(659.3, 0.26, (1, 0.2)) * env(int(0.26 * SR), 0.005, 0.12)
        return np.concatenate([a, b]) * 0.10
    if kind in ("success", "rise"):
        notes = [72, 76, 79, 84] if kind == "success" else [60, 67, 72]
        out = np.zeros(int(2.0 * SR))
        for k, m in enumerate(notes):
            sig = tone(note_hz(m), 1.4, (1, 0.5, 0.25, 0.1)) * np.exp(-n(1.4) * 3.2) * env(int(1.4 * SR), 0.004, 0.2)
            i = int(k * 0.09 * SR)
            out[i:i + len(sig)] += sig
        return out * (0.09 if kind == "success" else 0.07)
    return np.zeros(1)


for at, kind in events:
    place(mix, sfx(kind), at, 0.0)
fade_in, fade_out = int(1.0 * SR), int(2.5 * SR)
mix[:fade_in] *= np.linspace(0, 1, fade_in)[:, None]
mix[-fade_out:] *= np.linspace(1, 0, fade_out)[:, None]
mix *= 0.89 / np.abs(mix).max()
wav = os.path.join(ROOT, "docs", "_demo_audio.wav")
with wave.open(wav, "wb") as w:
    w.setnchannels(2)
    w.setsampwidth(2)
    w.setframerate(SR)
    w.writeframes((mix * 32767).astype("<i2").tobytes())

# ------------------------------------------------------------------ video
ff = os.environ.get("FFMPEG") or shutil.which("ffmpeg")
if not ff:
    import imageio_ffmpeg
    ff = imageio_ffmpeg.get_ffmpeg_exe()
mp4 = os.path.join(ROOT, "docs", "demo.mp4")
p = subprocess.Popen([ff, "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS),
                      "-i", "-", "-i", wav, "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-pix_fmt", "yuv420p",
                      "-c:a", "aac", "-b:a", "160k", "-shortest", "-movflags", "+faststart", mp4], stdin=subprocess.PIPE)
prev, done, carry = Image.new("RGB", (W, H), BG), 0, 0.0
for img, sec, fade in segs:
    carry += sec * FPS
    nf = int(carry) - done
    nfade = min(nf, int(fade * FPS))
    for i in range(nfade):
        a = (i + 1) / (nfade + 1)
        p.stdin.write(Image.blend(prev, img, a * a * (3 - 2 * a)).tobytes())
    raw = img.tobytes()
    for _ in range(nf - nfade):
        p.stdin.write(raw)
    done += nf
    prev = img
for _ in range(int(0.8 * FPS)):
    p.stdin.write(prev.tobytes())
p.stdin.close()
p.wait()
os.remove(wav)

# GIF for the README: same story, no sound, smaller.
gw, gh = 1200, 675
small = [(img.resize((gw, gh), Image.LANCZOS), sec) for img, sec, _ in segs]
merged = []
for img, sec in small:
    if merged and sec < 0.06 and merged[-1][1] < 0.12:
        merged[-1] = (img, merged[-1][1] + sec)           # typing: fewer GIF frames
    else:
        merged.append((img, sec))
pal = [im.quantize(colors=64, method=Image.Quantize.MEDIANCUT) for im, _ in merged]
gif = os.path.join(ROOT, "docs", "demo.gif")
pal[0].save(gif, save_all=True, append_images=pal[1:], duration=[round(d * 1000) for _, d in merged], loop=0, optimize=True)
print(f"{mp4}: {os.path.getsize(mp4) // 1024} KB, {TOTAL:.1f} s; {gif}: {os.path.getsize(gif) // 1024} KB")
