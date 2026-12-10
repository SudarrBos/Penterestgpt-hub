"""AZOVSTAL DAYZ — COMMUNITY / FOUNDERS ERA (video 12).
  python3 render10.py still 1.0 5.0 ...
  python3 render10.py full 4
"""
import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import font, W, H, text_width
import render4 as R4
import render3 as R3
from render3 import text_img, over, logo_frame
from timeline12 import *

R4.CHUNKS = CHUNKS
R4.HOT = HOT
WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out12"
WHITE = (236, 238, 240)
SILVER = (191, 197, 204)
RED = (181, 31, 43)
BLURPLE = (88, 101, 242)
REDF = np.array(RED, np.float32) / 255
BLUF = np.array(BLURPLE, np.float32) / 255
BLACK = np.array([16, 18, 22], np.float32) / 255
GRAPH = np.array([41, 45, 52], np.float32) / 255
GOLD = (212, 183, 119)
GOLDF = np.array(GOLD, np.float32) / 255
GTINT = (0.97, 0.80, 0.50)


def cl(x, a=0.0, b=1.0):
    return min(b, max(a, x))


def ease(u):
    u = cl(u); return u * u * (3 - 2 * u)


def eo(u):
    u = cl(u); return 1 - (1 - u) ** 3


def eob(u):  # ease out back
    u = cl(u); c = 1.9
    return 1 + (c + 1) * (u - 1) ** 3 + c * (u - 1) ** 2


def ss(a, b, t):
    return ease((t - a) / (b - a)) if b > a else float(t >= a)


ACCENTS = []


def acc(t, kind='tick'):
    ACCENTS.append((round(t, 3), kind))


_C = {}


def cache(key, fn):
    if key not in _C:
        _C[key] = fn()
    return _C[key]


def padim(im, p=28):
    can = Image.new('RGBA', (im.width + 2 * p, im.height + 2 * p), (0, 0, 0, 0))
    can.alpha_composite(im, (p, p))
    return can


# ------------------------------------------------------------------ backgrounds
def grad_bg(glow=REDF, gy=1500, k=0.22, glow2=None, g2y=500, k2=0.0):
    def mk():
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        f = BLACK + (GRAPH - BLACK) * np.clip(1 - np.abs(yy - 900) / 1300, 0, 1)[..., None] * 1.6
        g = np.exp(-(((xx - 540) / 700) ** 2 + ((yy - gy) / 650) ** 2))[..., None]
        f = f + g * glow * k
        if glow2 is not None:
            g2 = np.exp(-(((xx - 540) / 600) ** 2 + ((yy - g2y) / 520) ** 2))[..., None]
            f = f + g2 * glow2 * k2
        # brushed metal texture
        r = np.random.default_rng(3)
        n = r.standard_normal((H, W // 8)).astype(np.float32)
        n = np.asarray(Image.fromarray(((n * 0.5 + 0.5).clip(0, 1) * 255).astype(np.uint8)).resize((W, H), Image.BICUBIC), np.float32) / 255 - 0.5
        f = f * (1 + n[..., None] * 0.10)
        return f.astype(np.float32)
    return cache(('grad', tuple(glow), gy, k, None if glow2 is None else tuple(glow2), g2y, k2), mk)


def dust(f, t, n=90, seed=1, op=0.5, col=(0.85, 0.9, 1.0), up=1.0):
    r = np.random.default_rng(seed)
    P = r.uniform(0, 1, (n, 4))
    lay = Image.new('L', (W // 2, H // 2), 0); d = ImageDraw.Draw(lay)
    for x0, y0, z, ph in P:
        x = (x0 * W + 14 * math.sin(t * 0.4 + ph * 6) + t * 6 * z) % W / 2
        y = (y0 * H - up * t * (10 + 26 * z)) % H / 2
        s = 0.6 + 1.6 * z
        d.ellipse([x - s, y - s, x + s, y + s], fill=int(120 + 120 * z))
    lay = lay.filter(ImageFilter.GaussianBlur(1.0)).resize((W, H), Image.BILINEAR)
    a = np.asarray(lay, np.float32)[..., None] / 255 * op
    return f * (1 - a) + np.array(col, np.float32) * a


def burst(f, t, t0, cx, cy, n=70, seed=7, col=(1.0, 0.75, 0.7)):
    u = t - t0
    if u < 0 or u > 1.6:
        return f
    r = np.random.default_rng(seed)
    lay = Image.new('L', (W // 2, H // 2), 0); d = ImageDraw.Draw(lay)
    for k in range(n):
        ang = r.uniform(0, 2 * math.pi); sp = r.uniform(250, 1100); sz = r.uniform(0.8, 2.6)
        dist = sp * (1 - math.exp(-u * 3)) / 3
        x = (cx + math.cos(ang) * dist) / 2; y = (cy + math.sin(ang) * dist + 120 * u * u) / 2
        a = max(0, 1 - u / 1.6) * 255
        d.ellipse([x - sz, y - sz, x + sz, y + sz], fill=int(a))
    lay = lay.filter(ImageFilter.GaussianBlur(0.8)).resize((W, H), Image.BILINEAR)
    a = np.asarray(lay, np.float32)[..., None] / 255
    return f + a * np.array(col, np.float32) * 0.9


# ------------------------------------------------------------------ text helpers
def metal_text(txt, size, fnt='oswald', var='Bold', tracking=6, tint=None):
    def mk():
        m = text_img(txt, fnt, size, var, tracking, (255, 255, 255), pad=24)
        a = np.asarray(m, np.float32)[..., 3] / 255
        h, w = a.shape
        yy = np.linspace(0, 1, h, dtype=np.float32)[:, None]
        g = np.interp(yy, [0, 0.38, 0.5, 0.56, 1], [1.0, 0.86, 0.62, 0.80, 0.70])
        rgb = np.dstack([g * 242 / 255, g * 244 / 255, g * 248 / 255]) * np.ones((1, w, 1), np.float32)
        if tint is not None:
            rgb = rgb * np.array(tint, np.float32)
        # bevel: top edge highlight, bottom edge shadow
        up = np.clip(a - np.roll(a, 3, 0), 0, 1)
        dn = np.clip(a - np.roll(a, -3, 0), 0, 1)
        rgb = np.clip(rgb + up[..., None] * 0.25 - dn[..., None] * 0.3, 0, 1)
        return Image.fromarray((np.dstack([rgb, a]) * 255).astype(np.uint8), 'RGBA')
    return cache(('metal', txt, size, fnt, var, tracking, tint), mk)


def T(txt, size, col=WHITE, fnt='oswald', var='Bold', tracking=4):
    return text_img(txt, fnt, size, var, tracking, col)


# TikTok safe zone (video px): sides get cropped on tall phones, right column = buttons, bottom = description
SL, SR_TOP, SR_LOW, Y_ICONS = 80, 1000, 880, 900


def fit(im, cx, cy, extra=1.0):
    sr = SR_TOP if cy < Y_ICONS else SR_LOW
    mw = 2 * min(cx - SL, sr - cx) * extra
    if im.width - 56 > mw > 0:
        k = mw / (im.width - 56)
        src = im
        im = cache(('fit', id(src), int(mw)), lambda: src.resize((max(1, int(src.width * k)), max(1, int(src.height * k))), Image.LANCZOS))
    return im


def title(f, im, cx, cy, t, t0, t1=None, rise=26, shadow=0.75, mode='rise', dur=0.32):
    if t < t0:
        return f
    im = fit(im, cx, cy)
    u = t - t0
    a = eo(u / dur)
    if t1 is not None:
        a *= 1 - ss(t1 - 0.18, t1, t)
    if a <= 0.01:
        return f
    if mode == 'slam':
        sc = 1 + 0.6 * (1 - eo(u / 0.18))
        return over(f, im, cx, cy, min(1, u / 0.08) * (a if t1 else 1), scale=sc, shadow=shadow)
    if mode == 'pop':
        sc = 0.6 + 0.4 * eob(u / 0.3)
        return over(f, im, cx, cy, a, scale=sc, shadow=shadow)
    return over(f, im, cx, cy + (1 - a) * rise, a, blur=(1 - eo(u / 0.25)) * 6, shadow=shadow)


def mask_reveal(f, im, cx, cy, t, t0, dur=0.45, t1=None, shadow=0.6):
    """wipe left->right with a bright leading edge"""
    if t < t0:
        return f
    im = fit(im, cx, cy)
    u = eo((t - t0) / dur)
    out = 1 - ss(t1 - 0.2, t1, t) if t1 else 1.0
    if out <= 0:
        return f
    a = np.asarray(im, np.float32).copy()
    w = a.shape[1]
    xx = np.arange(w, dtype=np.float32)
    edge = u * (w + 60) - 30
    m = np.clip((edge - xx) / 30, 0, 1)
    a[..., 3] *= m[None, :]
    glow = np.exp(-((xx - edge) / 14) ** 2) * (u < 1)
    a[..., :3] = np.clip(a[..., :3] + glow[None, :, None] * 120, 0, 255)
    return over(f, Image.fromarray(a.astype(np.uint8), 'RGBA'), cx, cy, out, shadow=shadow)


def bar(f, x0, y0, w, h, col, a=1.0):
    x0, y0 = int(max(0, x0)), int(max(0, y0))
    if w < 1 or h < 1 or a <= 0:
        return f
    f[y0:int(y0 + h), x0:int(x0 + w)] = f[y0:int(y0 + h), x0:int(x0 + w)] * (1 - a) + np.array(col, np.float32) / 255 * a
    return f


def pill(txt, size=24, fill=(16, 18, 22, 170), col=WHITE, border=None, fnt='inter', var='SemiBold', tracking=3, padx=24):
    def mk():
        tx = text_img(txt, fnt, size, var, tracking, col, pad=14)
        can = Image.new('RGBA', (tx.width + padx * 2 - 28, tx.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        d.rounded_rectangle([0, 8, can.width - 1, can.height - 8], (can.height - 16) // 2, fill=fill, outline=border, width=3 if border else 0)
        can.alpha_composite(tx, (padx - 14, 0))
        return can
    return cache(('pill', txt, size, fill, col, border, fnt, var), mk)


# ------------------------------------------------------------------ logos
def clyde(wpx, col=(255, 255, 255)):
    def mk():
        im = Image.open(f"{WD}/assets/discord_white.png").convert('RGBA')
        im = im.resize((wpx, int(im.height * wpx / im.width)), Image.LANCZOS)
        a = np.asarray(im, np.float32)
        a[..., :3] = np.array(col, np.float32)
        return Image.fromarray(a.astype(np.uint8), 'RGBA')
    return cache(('clyde', wpx, col), mk)


def dc_badge(s):
    def mk():
        S = 3
        im = Image.new('RGBA', (s * S, s * S), (0, 0, 0, 0))
        ImageDraw.Draw(im).rounded_rectangle([0, 0, s * S - 1, s * S - 1], int(s * S * 0.27), fill=BLURPLE + (255,))
        im = im.resize((s, s), Image.LANCZOS)
        c = clyde(int(s * 0.62))
        im.alpha_composite(c, ((s - c.width) // 2, (s - c.height) // 2 + 2))
        return padim(im)
    return cache(('dcb', s), mk)


def a_logo(s):  # brand "A" tile from the supplied 512px logo
    def mk():
        im = Image.open(f"{WD}/assets/dc/logo512.jpg").convert('RGB').resize((s, s), Image.LANCZOS)
        m = Image.new('L', (s * 3, s * 3), 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, s * 3 - 1, s * 3 - 1], int(s * 3 * 0.27), fill=255)
        out = im.convert('RGBA'); out.putalpha(m.resize((s, s), Image.LANCZOS))
        ImageDraw.Draw(out).rounded_rectangle([1, 1, s - 2, s - 2], int(s * 0.27), outline=(255, 255, 255, 40), width=2)
        return padim(out)
    return cache(('alogo', s), mk)


def glow_disc(f, cx, cy, r, col, k):
    if k <= 0:
        return f
    y0, y1 = int(max(0, cy - 2.5 * r)), int(min(H, cy + 2.5 * r))
    x0, x1 = int(max(0, cx - 2.5 * r)), int(min(W, cx + 2.5 * r))
    yy, xx = np.mgrid[y0:y1, x0:x1].astype(np.float32)
    g = np.exp(-(((xx - cx) ** 2 + (yy - cy) ** 2) / (r * r)))[..., None]
    f[y0:y1, x0:x1] += g * np.array(col, np.float32) * k
    return f


# ------------------------------------------------------------------ characters (hero4 = the 4x4 emotion sheet)
_CH = {}


def char_img(pose, hpx, dark=0.0, folder='hero4'):
    if pose == 'heart':
        hpx = int(hpx * 1.32)
    key = (pose, hpx, dark, folder)
    if key not in _CH:
        im = Image.open(f"{WD}/assets/{folder}/{pose}.png").convert('RGBA')
        s = hpx / im.height
        im = im.resize((int(im.width * s), hpx), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.4, 50, 2))
        a = np.asarray(im, np.float32) / 255
        al = a[..., 3]
        # fade the hard bottom crop of the sheet
        fade = np.clip((hpx - np.arange(hpx)) / (hpx * 0.06), 0, 1)[:, None]
        a[..., 3] = al * fade
        if pose == 'heart':  # photo is cropped at the sides: soften those straight edges
            xx = np.arange(a.shape[1], dtype=np.float32)
            a[..., 3] *= np.clip(np.minimum(xx, a.shape[1] - 1 - xx) / (a.shape[1] * 0.07), 0, 1)[None, :]
            al = a[..., 3]
        rim = np.clip(al - np.roll(al, -6, 1), 0, 1)
        rim2 = np.clip(al - np.roll(al, 6, 1), 0, 1)
        rgb = a[..., :3] * 1.05
        rgb = np.clip(rgb + rim[..., None] * np.array([0.75, 0.78, 0.82]) * 0.30 + rim2[..., None] * REDF * 0.45, 0, 1)
        if dark:
            lum = rgb.mean(-1, keepdims=True)
            rgb = (lum * 0.5 + rgb * 0.5) * (1 - dark) + rim2[..., None] * REDF * 0.5 * dark + rim[..., None] * 0.35 * dark
        a[..., :3] = rgb
        _CH[key] = Image.fromarray((a * 255).clip(0, 255).astype(np.uint8), 'RGBA')
    return _CH[key]


def venv_build():
    from scipy.io import wavfile
    n = int(DUR * FPS) + 3
    e = np.zeros(n)
    for c, at in VOICE:
        sr, x = wavfile.read(f"{WD}/{TTS}/{c}.wav")
        x = x.astype(np.float32) / 32768
        hop = sr / FPS * TEMPO
        for i in range(int(len(x) / hop)):
            j = int(at * FPS) + i
            if 0 <= j < n:
                e[j] = max(e[j], np.sqrt((x[int(i * hop):int((i + 1) * hop)] ** 2).mean()))
    e = e / (e.max() + 1e-9)
    return np.convolve(e, np.ones(5) / 5, 'same')


VENV = venv_build()


def hero(f, t, poses, cx, hpx, t0, t1, enter='bottom', zoom=1.0, focus=0.3, dark=0.0, bottom=H + 30, out_mode='down'):
    """poses: [(t_switch, pose)]. zoom scales around the face (focus = face height fraction)."""
    if not (t0 <= t < t1):
        return f
    i = int(t * FPS)
    ve = VENV[min(i, len(VENV) - 1)]
    ts, pose = [p for p in poses if t >= p[0]][-1]
    im = char_img(pose, hpx, dark)
    u = t - t0
    pin = 1.0 if enter in ('cut', 'fade') else eo(u / 0.45)
    fin = eo(u / 0.3) if enter == 'fade' else 1.0
    pop = math.exp(-(t - ts) * 9) * 0.06 if ts > t0 else 0
    sc = zoom * (1 + pop + 0.014 * ve + 0.008 * math.sin(t * 1.7 + cx))
    hh = im.height * sc
    # anchor: bottom of image at `bottom`, but zoom grows around the face
    face_y = bottom - im.height * (1 - focus)
    y = face_y + hh * (0.5 - focus) + 5 * math.sin(t * 1.5 + cx * 0.01) - 8 * ve
    x = cx + 6 * math.sin(t * 0.9 + cx)
    if enter == 'bottom':
        y += (1 - pin) * 600
    elif enter == 'right':
        x += (1 - pin) * 700
    elif enter == 'left':
        x -= (1 - pin) * 700
    o = ss(t1 - 0.2, t1, t) if t1 < DUR else 0
    y += o * 500 if out_mode == 'down' else 0
    return over(f, im, x, y, fin * (1.0 - (o if out_mode == 'fade' else 0)), scale=sc, shadow=0.5)


def persp(im, yaw=0.0, pitch=0.0):
    """cheap perspective tilt (degrees)."""
    if abs(yaw) < 0.2 and abs(pitch) < 0.2:
        return im
    w, h = im.size
    ky = math.sin(math.radians(yaw)) * 0.5
    kp = math.sin(math.radians(pitch)) * 0.5
    # destination quad (tl, tr, br, bl)
    dl = h * ky * 0.5; dr = -dl
    dt = w * kp * 0.5; db = -dt
    dst = [(0 + dt, 0 + dl), (w - dt, 0 + dr), (w - db, h - dr), (0 + db, h - dl)]
    src = [(0, 0), (w, 0), (w, h), (0, h)]
    A = []; B = []
    for (x, y), (X, Y) in zip(dst, src):
        A.append([x, y, 1, 0, 0, 0, -X * x, -X * y]); B.append(X)
        A.append([0, 0, 0, x, y, 1, -Y * x, -Y * y]); B.append(Y)
    c = np.linalg.solve(np.array(A, float), np.array(B, float))
    return im.transform((w, h), Image.PERSPECTIVE, tuple(c), Image.BICUBIC)


def cursor_img():
    def mk():
        S = 3
        im = Image.new('RGBA', (40 * S, 56 * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        pts = [(4, 4), (4, 44), (14, 34), (21, 50), (28, 47), (21, 31), (35, 31)]
        d.polygon([(x * S, y * S) for x, y in pts], fill=(255, 255, 255, 255), outline=(10, 10, 12, 255), width=2 * S)
        return im.resize((40, 56), Image.LANCZOS)
    return cache('cursor', mk)


def gold_dust(f, t, op=0.6):
    return dust(f, t, 120, 21, op, col=(1.0, 0.85, 0.55), up=1.3)


def gold_rays(f, t, cx, cy, k):
    if k <= 0:
        return f
    def mk():
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        return np.arctan2(xx - cx, yy - cy), np.sqrt((xx - cx) ** 2 + (yy - cy) ** 2)
    ang, dist = cache(('grays', cx, cy), mk)
    v = (0.5 + 0.5 * np.sin(ang * 14 + t * 0.5)) ** 4 * np.exp(-dist / 700)
    return f + (v * k)[..., None] * GOLDF


def arrow_down(f, cx, cy, t, a=1.0, col=WHITE):
    for k in range(3):
        ph = (t * 2.2 - k * 0.25) % 1.0
        al = a * (0.35 + 0.65 * (1 - abs(ph - 0.5) * 2))
        y = cy + k * 34 + 10 * math.sin(t * 5)
        im = cache(('chev', col), lambda: _chev(col))
        f = over(f, im, cx, y, al)
    return f


def _chev(col):
    S = 3
    im = Image.new('RGBA', (90 * S, 50 * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.line([(8 * S, 8 * S), (45 * S, 40 * S), (82 * S, 8 * S)], fill=col + (255,), width=11 * S, joint='curve')
    return im.resize((90, 50), Image.LANCZOS)


