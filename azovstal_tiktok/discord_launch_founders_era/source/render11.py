"""AZOVSTAL DAYZ — DISCORD LAUNCH.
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
from timeline11 import *

R4.CHUNKS = CHUNKS
R4.HOT = HOT
WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out11"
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


def char_img(pose, hpx, dark=0.0, folder='hero3'):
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
        sr, x = wavfile.read(f"{WD}/tts11/{c}.wav")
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
    pin = 1.0 if enter == 'cut' else eo(u / 0.45)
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
    return over(f, im, x, y, 1.0 - (o if out_mode == 'fade' else 0), scale=sc, shadow=0.5)


# ------------------------------------------------------------------ real comments (from the earlier TikTok screenshot)
def comment_card(name, lines, av):
    def mk():
        fn = font('inter', 24, 'Medium'); ft = font('inter', 34, 'SemiBold')
        tw = max([text_width(name, fn)] + [text_width(l, ft) for l in lines])
        w = int(tw + 150); h = 66 + 46 * len(lines) + 12
        im = Image.new('RGBA', (w, h), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, w - 1, h - 1], 24, fill=(24, 26, 31, 235), outline=(255, 255, 255, 40), width=2)
        d.rectangle([0, 22, 5, h - 22], fill=RED + (255,))
        d.ellipse([26, 26, 92, 92], fill=(70, 74, 82, 255))
        d.text((59, 59), av, font=font('inter', 32, 'Bold'), fill=(255, 255, 255, 255), anchor='mm')
        d.text((116, 24), name, font=fn, fill=(150, 155, 165, 255))
        for i, l in enumerate(lines):
            d.text((116, 56 + i * 46), l, font=ft, fill=(242, 242, 242, 255))
        return padim(im)
    return cache(('cc', name), mk)


COMMENTS = [(T_HEAR + 0.25, 'SaLDiK', ['діскорд вже є в вас?', 'хочу зайти'], 'S', 330, 740, -3),
            (T_HEAR + 0.65, 'Андрей', ['дай дис канала'], 'А', 680, 880, 3)]


# ------------------------------------------------------------------ Discord screenshots (real)
def src2(key):
    def mk():
        im = Image.open(f"{WD}/assets/dc/{key}.jpg").convert('RGB')
        im = im.resize((im.width * 2, im.height * 2), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.6, 70, 1))
        return im
    return cache(('src2', key), mk)


def view(key, cx, cy, zoom, pw, ph):
    im = src2(key)
    w, h = pw / zoom, ph / zoom
    box = (2 * (cx - w / 2), 2 * (cy - h / 2), 2 * (cx + w / 2), 2 * (cy + h / 2))
    return im.resize((pw, ph), Image.BICUBIC, box=box)


def crop_card(key, box, wpx, border=RED, radius=22):
    def mk():
        im = src2(key).crop(tuple(2 * v for v in box))
        s = wpx / im.width
        im = im.resize((wpx, int(im.height * s)), Image.LANCZOS).convert('RGBA')
        m = Image.new('L', im.size, 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, fill=255)
        im.putalpha(m)
        ImageDraw.Draw(im).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, outline=(255, 255, 255, 60), width=2)
        return padim(im, 36)
    return cache(('crop', key, box, wpx), mk)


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


# ================================================================== FOUNDER'S ERA video
SCENES = [('hook', 0.0, T_HEAR), ('hear', T_HEAR, T_OPEN0), ('open', T_OPEN0, T_UI), ('ui', T_UI, T_ROLE),
          ('role', T_ROLE, T_SUP), ('sup', T_SUP, T_ATM), ('atm', T_ATM, T_CTA), ('cta', T_CTA, DUR + 1)]


def msrc(key):
    def mk():
        return Image.open(f"{WD}/assets/dc2/{key}.png").convert('RGB')
    return cache(('msrc', key), mk)


def mview(key, cy, pw, ph, x0=232, x1=1308):
    if key == 'forum':
        x0, x1 = 16, 1304
    im = msrc(key)
    z = pw / (x1 - x0)
    h = ph / z
    cy = min(max(cy, h / 2 + 250), im.height - h / 2 - 160)
    return im.resize((pw, ph), Image.BICUBIC, box=(x0, cy - h / 2, x1, cy + h / 2)), z, cy


def mcard(key, box, wpx, radius=26, blur_box=None):
    def mk():
        im = msrc(key).copy()
        if blur_box:
            reg = im.crop(blur_box).filter(ImageFilter.GaussianBlur(28))
            im.paste(reg, blur_box[:2])
        im = im.crop(box)
        s = wpx / im.width
        im = im.resize((wpx, int(im.height * s)), Image.LANCZOS).convert('RGBA')
        m = Image.new('L', im.size, 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, fill=255)
        im.putalpha(m)
        ImageDraw.Draw(im).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, outline=(255, 255, 255, 60), width=2)
        return padim(im, 36)
    return cache(('mcard', key, box, wpx), mk)


def jcard(key, box, wpx, radius=22, border=None):
    def mk():
        im = Image.open(f"{WD}/assets/dc/{key}.jpg").convert('RGB').crop(box)
        s = wpx / im.width
        im = im.resize((wpx, int(im.height * s)), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.2, 60, 1)).convert('RGBA')
        m = Image.new('L', im.size, 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, fill=255)
        im.putalpha(m)
        ImageDraw.Draw(im).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, outline=(border or (255, 255, 255)) + (200 if border else 60,), width=4 if border else 2)
        return padim(im, 36)
    return cache(('jcard', key, box, wpx, border), mk)


# ------------------------------------------------------------------ gold role assets (concept)
def gold_ring_badge(R):
    def mk():
        S = 2; r = R * S
        im = Image.new('RGBA', (2 * r + 8, 2 * r + 8), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        c = r + 4
        d.ellipse([c - r, c - r, c + r, c + r], fill=(22, 24, 29, 255))
        # gold ring with vertical gradient
        ring = Image.new('L', im.size, 0); dr = ImageDraw.Draw(ring)
        dr.ellipse([c - r, c - r, c + r, c + r], fill=255); dr.ellipse([c - r + 18 * S, c - r + 18 * S, c + r - 18 * S, c + r - 18 * S], fill=0)
        dr.ellipse([c - r + 28 * S, c - r + 28 * S, c + r - 28 * S, c + r - 28 * S], fill=255); dr.ellipse([c - r + 32 * S, c - r + 32 * S, c + r - 32 * S, c + r - 32 * S], fill=0)
        yy = np.linspace(0, 1, im.height)[:, None]
        g = np.interp(yy, [0, 0.3, 0.5, 0.62, 1], [1.12, 0.95, 0.62, 0.9, 0.7])
        col = np.dstack([g * GOLD[0], g * GOLD[1], g * GOLD[2]]) * np.ones((1, im.width, 1))
        gold = Image.fromarray(np.clip(col, 0, 255).astype(np.uint8), 'RGB').convert('RGBA'); gold.putalpha(ring)
        im.alpha_composite(gold)
        # star ticks
        for k in range(24):
            a = k / 24 * 2 * math.pi
            x0, y0 = c + math.sin(a) * (r - 8 * S), c - math.cos(a) * (r - 8 * S)
            d.ellipse([x0 - 3 * S, y0 - 3 * S, x0 + 3 * S, y0 + 3 * S], fill=(40, 34, 22, 255))
        im = im.resize((im.width // S, im.height // S), Image.LANCZOS)
        lg = logo_frame(int(R * 1.05))
        im.alpha_composite(lg, (im.width // 2 - lg.width // 2, im.height // 2 - lg.height // 2 + 4))
        return padim(im, 40)
    return cache(('gbadge', R), mk)


def role_chip():
    def mk():
        tx = text_img("FOUNDER'S ERA", 'inter', 38, 'Bold', 3, GOLD, pad=14)
        w = tx.width + 70; h = tx.height + 6
        can = Image.new('RGBA', (w, h), (0, 0, 0, 0)); d = ImageDraw.Draw(can)
        d.rounded_rectangle([0, 6, w - 1, h - 6], (h - 12) // 2, fill=(30, 27, 22, 240), outline=GOLD + (255,), width=3)
        d.ellipse([22, h // 2 - 11, 44, h // 2 + 11], fill=GOLD + (255,))
        can.alpha_composite(tx, (52, 3))
        return padim(can, 24)
    return cache('chip', mk)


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


# ------------------------------------------------------------------ Discord demo beats (mobile screenshots, real)
# (t0, headline, tag, source, camera y (src px), highlight rows (src y))
UIB = [
    (T_UI, 'СПІЛКУВАННЯ', '# спільний-чат', 'side2', 1250, [1360]),
    (wt('знаходити') - 0.12, 'ОДНОДУМЦІ', '# пошук-команди · голосові', 'side2', 1430, [1244, 1612, 1729, 1845, 1959]),
    (wt('стежити') - 0.12, 'РОЗРОБКА', '# новини · оновлення · щоденник-розробки', 'side1', 2080, [2024, 2140, 2256]),
    (wt('пропонувати') - 0.12, 'ПРОПОЗИЦІЇ', '# пропозиції', 'forum', 900, []),
]
PW, PH, PCY, PCX = 760, 670, 820, 505


def ui_panel(t):
    k = max(i for i, b in enumerate(UIB) if t >= b[0])
    tb, head, tag, key, cy1, rows = UIB[k]
    # camera: glide from previous position when same source, else small drift-in
    if k > 0 and UIB[k - 1][3] == key:
        cy0 = UIB[k - 1][4]
    else:
        cy0 = cy1 + 160
    cy = cy0 + (cy1 - cy0) * eo((t - tb) / 0.55) + 12 * math.sin(t * 0.7)
    im, z, cyc = mview(key, cy, PW, PH)
    im = im.convert('RGBA')
    ov = Image.new('RGBA', im.size, (0, 0, 0, 0)); d = ImageDraw.Draw(ov)
    for j, r in enumerate(rows):
        p = eo((t - tb - 0.3 - j * 0.08) / 0.35)
        if p <= 0:
            continue
        y = (r - cyc) * z + PH / 2
        x0 = (244 - 232) * z; x1 = x0 + (1297 - 244) * z * p
        col = RED
        d.rounded_rectangle([x0, y - 52 * z, x1, y + 52 * z], 16, fill=col + (40,), outline=col + (255,), width=4)
    if key == 'forum':
        p = eo((t - tb - 0.3) / 0.4)
        if p > 0:
            y0 = (552 - cyc) * z + PH / 2; y1 = (1097 - cyc) * z + PH / 2
            d.rounded_rectangle([(39 - 16) * z, y0, (39 - 16) * z + (1283 - 39) * z * p, y1], 22, outline=RED + (255,), width=5)
    im.alpha_composite(ov.filter(ImageFilter.GaussianBlur(9))); im.alpha_composite(ov)
    if rows or key == 'forum':
        ty = ((rows[0] if rows else 820) - cyc) * z + PH / 2
        tx = (1100 - (16 if key == 'forum' else 232)) * z
        p = eo((t - tb) / 0.4)
        im.alpha_composite(cursor_img(), (int(tx + 200 * (1 - p)), int(ty + 140 * (1 - p))))
    m = Image.new('L', im.size, 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, PW - 1, PH - 1], 34, fill=255)
    im.putalpha(m)
    ImageDraw.Draw(im).rounded_rectangle([0, 0, PW - 1, PH - 1], 34, outline=(255, 255, 255, 60), width=3)
    return padim(im, 36), k


# ------------------------------------------------------------------ scenes
def scene_hook(t):
    f = grad_bg(GOLDF, 600, 0.10, REDF, 1700, 0.0).copy()
    f = glow_disc(f, 680, 830, 260, GOLDF, 0.10 * eo(t / 0.8))
    f = dust(f, t, 70, 2, 0.3)
    # golden role card (concept) next to the character
    ta = wt('ексклюзивну') - 0.15
    if t >= 0.05:
        p = eob((t - 0.05) / 0.55)
        b = gold_ring_badge(140)
        f = over(f, persp(b, 18 * math.sin(t * 1.3)), 680, 820 + 6 * math.sin(t * 2), min(1, t / 0.2), scale=0.4 + 0.6 * p, shadow=0.8)
        f = title(f, metal_text("FOUNDER'S ERA", 64, 'inter', 'Bold', 6, tint=GTINT), 670, 1015, t, 0.35, rise=14, shadow=0.7)
        f = title(f, T('КОНЦЕПЦІЯ РОЛІ', 20, (170, 175, 182), 'inter', 'Bold', 5), 670, 1062, t, 0.6, rise=6, shadow=0.3)
    # quick cinematic zoom-in on the character
    z = 1.22 - 0.22 * eo(t / 0.6) + 0.05 * ease(t / 5)
    f = hero(f, t, [(0, 'smug'), (T_ASK - 0.05, 'confused')], 300, 860, 0.0, T_HEAR + 0.01, enter='cut', zoom=z, focus=0.25, bottom=H - 40)
    f = title(f, T('ЕКСКЛЮЗИВНА', 128, WHITE, tracking=4), 540, 310, t, 0.1, mode='rise')
    f = title(f, metal_text('РОЛЬ', 170, tracking=12, tint=GTINT), 540, 460, t, ta, mode='slam')
    f = title(f, pill('ТІЛЬКИ ДО ВІДКРИТТЯ СЕРВЕРА', 34, (16, 18, 22, 215), WHITE, RED + (255,), 'oswald', 'Bold', 4, 30), 540, 600, t, wt('відкриття') - 0.1, rise=12)
    if t >= T_ASK:
        u = t - T_ASK
        f = title(f, T('СЛУХАЙ УВАЖНО', 46, RED, 'oswald', 'Bold', 5), 660, 1125, t, wt('слухай') - 0.05, mode='pop')
    return f


def scene_hear(t):
    f = grad_bg(REDF, 1650, 0.24).copy()
    f = dust(f, t, 70, 3, 0.3)
    f = hero(f, t, [(T_HEAR, 'laugh')], 520, 860, T_HEAR, T_OPEN0 + 0.01, enter='bottom', focus=0.26, zoom=1.0 + 0.04 * ease((t - T_HEAR) / 3), bottom=H + 10)
    for ta, name, lines, av, cx, cy, rot in COMMENTS:
        if t < ta:
            continue
        p = eob((t - ta) / 0.35)
        o = 1 - ss(T_OPEN0 - 0.2, T_OPEN0, t)
        f = over(f, comment_card(name, lines, av), cx + 8 * math.sin(t * 1.3 + cx), cy + (1 - p) * 60, min(1, (t - ta) / 0.15) * o, scale=0.75 + 0.25 * p, shadow=0.8)
    f = title(f, T('КОМЕНТАРІ ПІД НАШИМ TIKTOK', 24, (150, 155, 165), 'inter', 'Bold', 4), 540, 620, t, T_HEAR + 0.25, T_OPEN0, rise=0, shadow=0.4)
    f = title(f, T('ВИ ПРОСИЛИ.', 128, WHITE, tracking=6), 540, 300, t, wt('просили') - 0.08, mode='rise')
    f = title(f, T('МИ ПОЧУЛИ.', 128, RED, tracking=6), 540, 450, t, wt('почули') - 0.08, mode='slam')
    return f


def scene_open(t):
    drop = t >= T_OPEN
    k0 = ss(T_OPEN0, T_OPEN0 + 0.25, t)
    f = grad_bg(REDF, 1900, 0.34, BLUF, 700, 0.0).copy() * (0.55 + 0.45 * ss(T_OPEN - 0.05, T_OPEN + 0.3, t))
    f = f * k0 + BLACK * (1 - k0)
    # interface appearing behind: real sidebar, blurred, rising
    def mk():
        im = msrc('side1').crop((150, 120, 1320, 2700)).resize((780, 1720), Image.BILINEAR).filter(ImageFilter.GaussianBlur(3))
        return im.convert('RGBA')
    sb = cache('openbg', mk)
    u = t - T_OPEN0
    f = over(f, sb, 540, 1100 - 140 * eo(u / 2.5), 0.16 + 0.10 * drop)
    f = dust(f, t, 100, 5, 0.25 + 0.2 * drop, up=1.6)
    ly = 660 if not drop else 660 - 110 * eo((t - T_OPEN) / 0.35)
    td = wt('Discord', T_OPEN0)
    p = eo((t - T_OPEN0 - 0.1) / 0.5)
    f = glow_disc(f, 350, ly, 160, REDF, 0.22 * p)
    f = over(f, a_logo(210), 350 - (1 - p) * 200, ly, p, blur=(1 - p) * 10, shadow=0.7)
    if t >= td - 0.1:
        q = eo((t - td + 0.1) / 0.45)
        f = glow_disc(f, 730, ly, 170, BLUF, (0.3 + 0.35 * drop) * q)
        f = over(f, dc_badge(210), 730 + (1 - q) * 200, ly, q, blur=(1 - q) * 10, shadow=0.7)
        f = over(f, T('×', 80, SILVER, 'inter', 'Bold', 0), 540, ly - 6, q * 0.8)
    if not drop:
        f = mask_reveal(f, T('OFFICIAL · AZOVSTAL DAYZ', 44, WHITE, 'inter', 'Bold', 10), 540, 960, t, wt('AZOVSTAL', T_OPEN0) - 0.05, 0.5)
    else:
        uu = t - T_OPEN
        f = burst(f, t, T_OPEN, 540, 950, 90, 11)
        f = over(f, fit(metal_text('DISCORD', 200, tracking=10), 540, 820), 540, 820, min(1, uu / 0.05), scale=1 + 0.45 * (1 - eo(uu / 0.18)), shadow=0.85)
        u2 = uu - 0.12
        if u2 > 0:
            f = over(f, fit(T('ВЖЕ ВІДКРИТО', 120, RED, tracking=6), 540, 1000), 540, 1000, min(1, u2 / 0.05), scale=1 + 0.45 * (1 - eo(u2 / 0.18)), shadow=0.85)
            w = int(600 * eo(u2 / 0.4)); f = bar(f, 540 - w // 2, 1085, w, 5, WHITE, 0.5)
        sw = (t - T_OPEN - 0.3) / 0.6
        if 0 < sw < 1:
            yy, xx = np.mgrid[700:930, 120:960].astype(np.float32)
            pos = (xx - 120 + 0.4 * (yy - 700)) / 1000
            f[700:930, 120:960] += np.exp(-((pos - sw * 1.3 + 0.15) / 0.04) ** 2)[..., None] * 0.18
    return f


def scene_ui(t):
    f = grad_bg(REDF, 1700, 0.16).copy()
    f = dust(f, t, 50, 6, 0.2)
    k = max(i for i, b in enumerate(UIB) if t >= b[0])
    tb, head, tag, key, _, _ = UIB[k]
    nxt = UIB[k + 1][0] if k + 1 < len(UIB) else T_ROLE
    pin = eo((t - T_UI) / 0.5)
    pan, _ = ui_panel(t)
    sw = 1 - eo((t - tb) / 0.3) if k > 0 and UIB[k - 1][3] != key else 0  # source switch kick
    out = ss(T_ROLE - 0.3, T_ROLE, t)
    f = over(f, persp(pan, 6 * (1 - pin) + 1.4 * math.sin(t * 0.8) + 8 * sw, -2.0), PCX - out * 300, PCY + (1 - pin) * 120 + sw * 40, pin * (1 - out), shadow=0.9)
    hs = 128 if len(head) < 10 else 112
    f = title(f, T(head, hs, WHITE, tracking=5), 540, 300, t, tb, nxt, mode='pop' if k % 2 else 'rise')
    if t > tb:
        w = int(200 * eo((t - tb - 0.1) / 0.35))
        f = bar(f, 540 - w // 2, 300 + hs * 0.55, w, 8, RED, 1 - ss(nxt - 0.18, nxt, t))
    f = title(f, pill(tag, 26, (16, 18, 22, 215), WHITE, RED + (255,)), 540, 430, t, tb + 0.12, nxt, rise=10)
    poses = [(T_UI, 'doubt'), (UIB[2][0], 'skeptic'), (UIB[3][0], 'doubt')]
    f = hero(f, t, poses, 760, 470, T_UI + 0.15, T_ROLE, enter='right', focus=0.28, bottom=H - 60)
    return f


def scene_role(t):
    u = t - T_ROLE
    f = grad_bg(GOLDF, 650, 0.16).copy()
    f = gold_rays(f, t, 540, 590, 0.10 * ss(T_ROLE, T_ROLE + 1.0, t))
    f = gold_dust(f, t, 0.5)
    if u < 0.3:
        f = f * ease(u / 0.3)
    # reward reveal
    tr = T_ROLE + 0.25
    if t >= tr:
        v = t - tr
        p = eob(v / 0.7)
        f = glow_disc(f, 540, 590, 230, GOLDF, 0.25 * min(1, v / 0.3) + 0.5 * math.exp(-v * 4))
        f = burst(f, t, tr + 0.15, 540, 590, 80, 23, col=(1.0, 0.85, 0.5))
        b = gold_ring_badge(175)
        f = over(f, persp(b, 25 * (1 - eo(v / 1.2)) + 6 * math.sin(t * 1.1)), 540, 590 + 8 * math.sin(t * 1.6), min(1, v / 0.15), scale=0.3 + 0.7 * p, shadow=0.85)
        # shine sweep over badge every 2.6 s
        sw = ((v - 0.6) % 2.6) / 0.7
        if v > 0.6 and sw < 1:
            yy, xx = np.mgrid[390:790, 340:740].astype(np.float32)
            pos = (xx - 340 + 0.5 * (yy - 390)) / 600
            f[390:790, 340:740] += np.exp(-((pos - sw * 1.3 + 0.15) / 0.035) ** 2)[..., None] * 0.16 * GOLDF / GOLDF.max()
    f = title(f, metal_text("FOUNDER'S ERA", 104, tracking=5, tint=GTINT), 540, 860, t, tr + 0.35, mode='slam')
    f = title(f, pill('КОНЦЕПЦІЯ РОЛІ · ВИГЛЯД МОЖЕ ЗМІНИТИСЯ', 22, (16, 18, 22, 200), (200, 205, 212), (255, 255, 255, 70)), 540, 290, t, tr + 0.5, rise=8, shadow=0.3)
    seq = [('ЛИШЕ ДО ВІДКРИТТЯ СЕРВЕРА', wt('приєднається') - 0.1), ('ЕКСКЛЮЗИВНА РОЛЬ', wt('ексклюзивну', T_ROLE) - 0.1), ('БУВ З НАМИ З ПОЧАТКУ', wt('були') - 0.1)]
    for i, (txt, ts) in enumerate(seq):
        te = seq[i + 1][1] if i + 1 < len(seq) else T_SUP
        col = WHITE if i != 1 else GOLD
        f = title(f, T(txt, 70 if len(txt) < 20 else 56, col, tracking=5 if len(txt) < 20 else 3), 520, 985, t, ts, te, mode='rise')
    f = title(f, role_chip(), 520, 1095, t, wt('отримають') - 0.05, mode='pop', shadow=0.7)
    f = title(f, T('БЕЗКОШТОВНО · БЕЗ ДОНАТІВ · БЕЗ ІГРОВИХ ПЕРЕВАГ', 22, (190, 195, 202), 'inter', 'Bold', 3), 520, 1180, t, wt('отримають') + 0.4, rise=8, shadow=0.4)
    f = hero(f, t, [(T_ROLE, 'smug')], 230, 470, T_ROLE + 0.3, T_SUP, enter='left', focus=0.28, bottom=H - 60)
    return f


def scene_sup(t):
    u = t - T_SUP
    f = grad_bg(REDF, 1700, 0.12).copy()
    f = dust(f, t, 40, 9, 0.18, up=0.5)
    if u < 0.35:
        f = f * ease(u / 0.35)
    f = title(f, T('ПІДТРИМКА ПРОЄКТУ', 86, WHITE, tracking=4), 540, 300, t, T_SUP + 0.1)
    tv = wt('виключно') - 0.1
    f = title(f, T('ВИКЛЮЧНО ДОБРОВІЛЬНО', 62, RED, tracking=6), 540, 410, t, tv, mode='pop')
    p = eo((u - 0.2) / 0.6)
    card = jcard('support', (62, 45, 495, 352), 700)
    f = over(f, persp(card, 4 * (1 - p) + 1.0 * math.sin(t * 0.6)), 505, 790 + (1 - p) * 80 - 25 * ease(u / 8), p, shadow=0.85)
    if t >= tv - 0.3:
        q = eo((t - tv + 0.3) / 0.45)
        cb = jcard('support', (62, 555, 495, 605), 700, border=RED)
        f = over(f, cb, 505, 1175 + (1 - q) * 40, q, shadow=0.85)
    poses = [(T_SUP, 'doubt'), (wt('будемо') - 0.1, 'smug')]
    f = hero(f, t, poses, 770, 440, T_SUP + 0.3, T_ATM, enter='right', focus=0.28, bottom=H - 60)
    return f


def scene_atm(t):
    lt = t - T_ATM
    bg = R3.render_scene('indus', t, lt + 3.0)
    lum = bg.mean(-1, keepdims=True)
    f = (lum * 0.35 + bg * 0.65) * 0.9 * np.array([0.95, 0.98, 1.05], np.float32)
    yy = np.linspace(0, 1, H, dtype=np.float32)[:, None, None]
    f = f * (1 - 0.6 * np.clip(1 - yy / 0.4, 0, 1)) + REDF * 0.10 * np.exp(-((yy - 0.62) / 0.1) ** 2)
    if lt < 0.4:
        f = f * ease(lt / 0.4)
    f = hero(f, t, [(T_ATM, 'offended')], 520, 840, T_ATM, T_CTA + 0.01, enter='bottom', focus=0.27, dark=0.3, zoom=1.0 + 0.05 * ease(lt / 3), bottom=H - 40)
    f = mask_reveal(f, T('СТАНЬ ЧАСТИНОЮ', 104, WHITE, tracking=6), 540, 320, t, T_ATM + 0.35, 0.7)
    f = mask_reveal(f, T('НАШОЇ ІСТОРІЇ.', 116, RED, tracking=6), 540, 455, t, T_ATM + 0.95, 0.8)
    f = title(f, pill('DISCORD ВІДКРИТО · ІГРОВІ СЕРВЕРИ В РОЗРОБЦІ', 22, (16, 18, 22, 190), (200, 205, 212), (255, 255, 255, 70)), 540, 575, t, T_ATM + 1.4, rise=8, shadow=0.3)
    return f


def scene_cta(t):
    lt = t - T_CTA
    f = grad_bg(REDF, 1750, 0.28, BLUF, 250, 0.16).copy()
    f = dust(f, t, 90, 8, 0.35)
    if lt < 0.25:
        f = f * ease(lt / 0.25) + 0.15 * (1 - ease(lt / 0.25))
    p = eob(lt / 0.5); bob = 6 * math.sin(t * 2.0)
    f = glow_disc(f, 390, 290, 120, REDF, 0.16 * min(1, lt / 0.5)); f = glow_disc(f, 690, 290, 120, BLUF, 0.28 * min(1, lt / 0.5))
    f = over(f, a_logo(150), 390, 290 + bob, min(1, lt / 0.2), scale=0.6 + 0.4 * p, shadow=0.7)
    f = over(f, dc_badge(150), 690, 290 - bob, min(1, max(0, lt - 0.08) / 0.2), scale=0.6 + 0.4 * eob((lt - 0.08) / 0.5), shadow=0.7)
    f = over(f, T('×', 56, SILVER, 'inter', 'Bold', 0), 540, 286, min(1, lt / 0.3) * 0.8)
    f = title(f, T('ПРИЄДНУЙСЯ', 112, WHITE, tracking=6), 540, 450, t, T_CTA + 0.15, mode='rise')
    f = title(f, metal_text('ДО DISCORD', 112, tracking=6, tint=(1.0, 0.35, 0.38)), 540, 575, t, T_CTA + 0.35, mode='slam')
    tp = wt('Посилання') - 0.05
    if t >= tp:
        q = eo((t - tp) / 0.45)
        bio = crop_card('profile', (30, 578, 760, 826), 680, radius=26)
        f = over(f, bio, 520, 775 + (1 - q) * 60, q, shadow=0.8)
    ta = wt('описі') - 0.2
    if t >= ta:
        q = eo((t - ta) / 0.35)
        f = over(f, pill('ПОСИЛАННЯ В ПРОФІЛІ', 42, RED + (255,), WHITE, None, 'oswald', 'Bold', 4, 32), 520, 945 + (1 - q) * 30, q, scale=0.85 + 0.15 * eob((t - ta) / 0.35), shadow=0.7)
        f = arrow_down(f, 520, 1020, t, q)
    tl = VO_END + 0.1
    f = title(f, T('AZOVSTAL DAYZ', 36, SILVER, 'inter', 'Bold', 14), 520, 1150, t, tl, rise=8, shadow=0.3)
    poses = [(T_CTA, 'laugh'), (wt('Побачимось') - 0.1, 'smug')]
    f = hero(f, t, poses, 520, 600, T_CTA + 0.1, DUR + 1, enter='bottom', focus=0.27, bottom=H - 80)
    return f


FN = {'hook': scene_hook, 'hear': scene_hear, 'open': scene_open, 'ui': scene_ui, 'role': scene_role, 'sup': scene_sup, 'atm': scene_atm, 'cta': scene_cta}
CAPY = {'hook': 1420, 'hear': 1420, 'open': 1400, 'ui': 1300, 'role': 1290, 'sup': 1310, 'atm': 1420, 'cta': 1150}

acc(0.0, 'hookhit'); acc(wt('ексклюзивну') - 0.15, 'stamp'); acc(wt('відкриття') - 0.1, 'tick'); acc(wt('слухай') - 0.05, 'tick')
acc(T_HEAR, 'whoosh'); acc(COMMENTS[0][0], 'notif'); acc(COMMENTS[1][0], 'notif'); acc(wt('просили') - 0.08, 'tick'); acc(wt('почули') - 0.08, 'hit')
acc(T_OPEN0, 'riser'); acc(wt('Discord', T_OPEN0) - 0.1, 'soft'); acc(T_OPEN, 'drop')
for b in UIB:
    acc(b[0], 'swipe'); acc(b[0] + 0.4, 'click')
acc(T_ROLE + 0.25, 'reward'); acc(T_ROLE + 0.6, 'stamp')
for w_ in ['приєднається', 'були']:
    acc(wt(w_) - 0.1, 'soft')
acc(wt('ексклюзивну', T_ROLE) - 0.1, 'shimmer'); acc(wt('отримають') - 0.05, 'notif')
acc(T_SUP, 'whoosh'); acc(wt('виключно') - 0.1, 'soft')
acc(T_ATM, 'boom'); acc(T_ATM + 0.95, 'hit')
acc(T_CTA, 'whoosh'); acc(T_CTA + 0.35, 'impact'); acc(wt('Посилання') - 0.05, 'swipe'); acc(wt('описі') - 0.2, 'click'); acc(VO_END + 0.1, 'logo')

VIG = None
GRAIN = None
CAP_CX, CAP_W = 505, 760


def captions(f, t, y):
    for ch in CHUNKS:
        a0, a1 = ch[0][0], ch[-1][1]
        nxt = [c for c in CHUNKS if c[0][0] > a0]
        end = min(a1 + 0.35, nxt[0][0][0]) if nxt else a1 + 0.35
        if not (a0 - 0.05 <= t < end):
            continue
        ims = [R4.cap_word(w, False) for _, _, w in ch]
        gap = 14
        tot = sum(im.width for im in ims) + gap * (len(ims) - 1)
        sc = min(0.86, CAP_W / tot)
        p = R4.ease_out((t - a0 + 0.05) / 0.14)
        sc *= 0.86 + 0.14 * p
        x = CAP_CX - tot * sc / 2
        for (wa, wb, w), im in zip(ch, ims):
            ww = im.width * sc
            cur = wa <= t < wb + 0.04
            spoken = t >= wa
            hot = w in HOT
            if cur:
                bx0, bx1 = int(x + 4 * sc), int(x + ww - 4 * sc)
                by0, by1 = int(y - 50 * sc), int(y + 58 * sc)
                kk = R4.ease_out((t - wa) / 0.08)
                col = R4.CRIMSON if not hot else R4.STEEL
                f[max(0, by0):by1, max(0, bx0):bx1] = f[max(0, by0):by1, max(0, bx0):bx1] * (1 - 0.92 * kk) + col * 0.92 * kk
                img = R4.cap_word(w, False) if not hot else text_img(w.upper(), 'oswald', R4.CAP_SIZE, 'Bold', 2, (16, 17, 20), pad=10)
                f = over(f, img, x + ww / 2, y, p, scale=sc * (1.0 + 0.06 * math.exp(-(t - wa) * 14)), shadow=0.0)
            else:
                img = R4.cap_word(w, hot and spoken)
                f = over(f, img, x + ww / 2, y, p * (1.0 if spoken else 0.55), scale=sc, shadow=0.9)
            x += ww + gap * sc
    return f


def frame(i):
    global VIG, GRAIN
    t = i / FPS
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        d = np.sqrt(((xx - W / 2) / (W * 0.62)) ** 2 + ((yy - H / 2) / (H * 0.62)) ** 2)
        VIG = np.clip(1 - 0.6 * np.clip(d - 0.45, 0, 1) ** 1.6, 0, 1)[..., None]
        r = np.random.default_rng(5)
        GRAIN = [r.standard_normal((H // 2, W // 2)).astype(np.float32).repeat(2, 0).repeat(2, 1)[..., None] for _ in range(8)]
    name = [s for s in SCENES if s[1] <= t < s[2]][0][0]
    f = FN[name](t)
    f = f * VIG + BLACK * (1 - VIG) * 0.5
    f = captions(f, t, CAPY[name])
    for tf, k in [(T_OPEN, 0.5), (T_ROLE + 0.25, 0.25), (T_CTA, 0.1), (T_HEAR, 0.08)]:
        if tf - 0.01 <= t < tf + 0.2:
            f = f + (1 - (t - tf) / 0.2) * k
    sh = 0
    if T_OPEN <= t < T_OPEN + 0.45:
        sh = 16 * math.exp(-(t - T_OPEN) * 8)
    if sh > 0.5:
        r = np.random.default_rng(i)
        f = np.roll(f, (int(r.uniform(-sh, sh)), int(r.uniform(-sh, sh))), (0, 1))
    f = f + GRAIN[i % 8] * 0.016
    if t < 0.06:
        f = f * ss(0, 0.06, t)
    if t > DUR - 0.3:
        f = f * (1 - ss(DUR - 0.3, DUR, t)) + BLACK * ss(DUR - 0.3, DUR, t)
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/chunk_{k:02d}.mp4"
    p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                          '-c:v', 'libx264', '-preset', 'medium', '-crf', '14', '-pix_fmt', 'yuv420p', out], stdin=subprocess.PIPE)
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
    p.stdin.close(); p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts)
            im = Image.fromarray(frame(int(round(tt * FPS))))
            if os.environ.get('GUIDE'):
                d = ImageDraw.Draw(im, 'RGBA')
                d.rectangle([0, 0, SL, H], fill=(0, 255, 0, 60)); d.rectangle([W - SL, 0, W, H], fill=(0, 255, 0, 60))
                d.rectangle([0, 0, W, 230], fill=(0, 255, 0, 60)); d.rectangle([0, 1500, W, H], fill=(0, 255, 0, 60))
                d.rectangle([SR_LOW + 20, Y_ICONS, W, 1500], fill=(255, 0, 255, 60))
            im.save(f"{OUT}/still_{tt:05.2f}.jpg", quality=88)
    else:
        from multiprocessing import Pool
        NF = int(round(DUR * FPS))
        nw = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        nch = nw * 3
        bounds = [(k, NF * k // nch, NF * (k + 1) // nch) for k in range(nch)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{OUT}/list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done')
