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
from timeline10 import *

R4.CHUNKS = CHUNKS
R4.HOT = HOT
WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out10"
WHITE = (242, 242, 242)
SILVER = (191, 197, 204)
RED = (198, 30, 50)
BLURPLE = (88, 101, 242)
REDF = np.array(RED, np.float32) / 255
BLUF = np.array(BLURPLE, np.float32) / 255
BLACK = np.array([11, 12, 14], np.float32) / 255
GRAPH = np.array([23, 25, 29], np.float32) / 255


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


SCENES = [('hook', 0.0, T_CLOCK), ('clock', T_CLOCK, T_SMUG), ('smug', T_SMUG, T_REV), ('reveal', T_REV, T_UI),
          ('ui', T_UI, T_ATM), ('atm', T_ATM, T_CTA), ('cta', T_CTA, DUR + 1)]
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


def title(f, im, cx, cy, t, t0, t1=None, rise=26, shadow=0.75, mode='rise', dur=0.32):
    if t < t0:
        return f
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


def char_img(pose, hpx, dark=0.0):
    key = (pose, hpx, dark)
    if key not in _CH:
        im = Image.open(f"{WD}/assets/hero4/{pose}.png").convert('RGBA')
        s = hpx / im.height
        im = im.resize((int(im.width * s), hpx), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.4, 50, 2))
        a = np.asarray(im, np.float32) / 255
        al = a[..., 3]
        # fade the hard bottom crop of the sheet
        fade = np.clip((hpx - np.arange(hpx)) / (hpx * 0.10), 0, 1)[:, None]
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
        sr, x = wavfile.read(f"{WD}/tts10/{c}.wav")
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


COMMENTS = [(0.30, 'SaLDiK', ['діскорд вже є в вас?', 'хочу зайти'], 'S', 330, 745, -3),
            (0.70, 'Андрей', ['дай дис канала'], 'А', 760, 890, 3)]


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


# sidebar rows in the #вітання screenshot (original px): y centre
ROW = {'tiket': 164, 'wait': 182, 'vitannia': 221, 'about': 239, 'news': 257, 'upd': 275, 'diary': 293, 'rules': 311, 'faq': 329,
       'support': 347, 'ideas': 386, 'ideas2': 404, 'polls': 422, 'media': 440, 'team': 458, 'chat': 476, 'r1': 515, 'r2': 533, 'r3': 551, 'r4': 569}

# UI beats: (t0, headline, tag, rows to frame, camera y, pose)
UIB = [
    (T_UI, None, '#вітання', [], 221, 'laugh'),
    (wt('стежити') - 0.12, 'РОЗРОБКА', '# щоденник-розробки', ['diary'], 285, 'point'),
    (wt('першими') - 0.12, 'НОВИНИ', '# новини', ['news'], 262, 'thumbs'),
    (wt('оновлення') - 0.1, 'ОНОВЛЕННЯ', '# оновлення', ['upd'], 266, 'thumbs'),
    (wt('ділитися') - 0.12, 'ТВОЇ ІДЕЇ', '# пропозиції', ['ideas', 'ideas2'], 398, 'think'),
    (wt('спілкуватися') - 0.1, 'СПІЛКУВАННЯ', '# спільний-чат', ['chat'], 456, 'laugh'),
    (wt('знаходити') - 0.1, 'ТВОЯ КОМАНДА', '# пошук-команди · голосові', ['team', 'r1', 'r2', 'r3', 'r4'], 512, 'serious'),
    (seg_end('s6') + 0.08, 'ПІДТРИМКА', '# створити-тікет', ['tiket'], 178, 'point'),
]
PW, PH, PCY = 960, 640, 900
ZOOM = 3.5


def ui_cam(t):
    """camera y (orig px) + active beat index"""
    k = max(i for i, b in enumerate(UIB) if t >= b[0])
    y1 = UIB[k][4]
    y0 = UIB[k - 1][4] if k > 0 else y1
    m = eo((t - UIB[k][0]) / 0.5)
    return y0 + (y1 - y0) * m, k


def ui_panel(t):
    cy, k = ui_cam(t)
    cx = 138
    im = view('welcome', cx, cy, ZOOM, PW, PH).convert('RGBA')
    ov = Image.new('RGBA', im.size, (0, 0, 0, 0)); d = ImageDraw.Draw(ov)
    tb = UIB[k][0]
    rows = UIB[k][3]
    for j, r in enumerate(rows):
        p = eo((t - tb - 0.25 - j * 0.07) / 0.35)
        if p <= 0:
            continue
        y = (ROW[r] - cy) * ZOOM + PH / 2
        x0 = (6 - cx) * ZOOM + PW / 2; x1 = x0 + (152 * ZOOM) * p
        col = BLURPLE if r in ('r1', 'r2', 'r3', 'r4') else RED
        d.rounded_rectangle([x0, y - 9.5 * ZOOM, x1, y + 9.5 * ZOOM], 14, fill=col + (46,), outline=col + (255,), width=4)
    glow = ov.filter(ImageFilter.GaussianBlur(10))
    im.alpha_composite(glow); im.alpha_composite(ov)
    # cursor travels to the first highlighted row
    if rows:
        ty = (ROW[rows[0]] - cy) * ZOOM + PH / 2
        tx = (130 - cx) * ZOOM + PW / 2
        p = eo((t - tb) / 0.4)
        sx, sy = tx + 260 * (1 - p), ty + 160 * (1 - p)
        cur = cursor_img()
        clk = math.exp(-max(0, t - tb - 0.4) * 12) if t > tb + 0.4 else 0
        c2 = cur.resize((int(40 * (1 - 0.15 * clk)), int(56 * (1 - 0.15 * clk))))
        im.alpha_composite(c2, (int(sx), int(sy)))
    m = Image.new('L', im.size, 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, PW - 1, PH - 1], 30, fill=255)
    im.putalpha(m)
    ImageDraw.Draw(im).rounded_rectangle([0, 0, PW - 1, PH - 1], 30, outline=(255, 255, 255, 55), width=3)
    return im, k


def ui_bg(t):
    def mk():
        im = Image.open(f"{WD}/assets/dc/welcome.jpg").convert('RGB')
        s = 2200 / im.height
        im = im.resize((int(im.width * s), 2200), Image.BILINEAR).filter(ImageFilter.GaussianBlur(18))
        return np.asarray(im, np.float32) / 255
    big = cache('uibg', mk)
    u = t - T_UI
    x0 = int(80 + u * 22); y0 = int(140 - u * 6)
    f = big[y0:y0 + H, x0:x0 + W] * 0.22 + GRAPH * 0.6
    return f


# ------------------------------------------------------------------ clock
def clock_img(r, hm, sec_ang, alpha=1.0):
    S = 2
    R = r * S
    im = Image.new('RGBA', (2 * R + 40, 2 * R + 40), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    c = R + 20
    d.ellipse([c - R, c - R, c + R, c + R], fill=(20, 22, 27, 235), outline=(191, 197, 204, 255), width=int(10 * S))
    d.ellipse([c - R + 26 * S, c - R + 26 * S, c + R - 26 * S, c + R - 26 * S], outline=(255, 255, 255, 30), width=2 * S)
    for k in range(60):
        a = k / 60 * 2 * math.pi
        l = 34 * S if k % 5 == 0 else 14 * S
        w = 7 * S if k % 5 == 0 else 3 * S
        x0, y0 = c + math.sin(a) * (R - 40 * S), c - math.cos(a) * (R - 40 * S)
        x1, y1 = c + math.sin(a) * (R - 40 * S - l), c - math.cos(a) * (R - 40 * S - l)
        d.line([(x0, y0), (x1, y1)], fill=(220, 224, 230, 255) if k % 5 == 0 else (130, 136, 145, 255), width=w)
    hh, mm = hm
    ah = (hh % 12 + mm / 60) / 12 * 2 * math.pi; am = mm / 60 * 2 * math.pi
    for ang, ln, wd, col in [(ah, 0.5, 16, (242, 242, 242)), (am, 0.74, 10, (242, 242, 242)), (sec_ang, 0.82, 5, RED)]:
        d.line([(c - math.sin(ang) * R * 0.12, c + math.cos(ang) * R * 0.12), (c + math.sin(ang) * R * ln, c - math.cos(ang) * R * ln)],
               fill=col + (255,), width=wd * S)
    d.ellipse([c - 14 * S, c - 14 * S, c + 14 * S, c + 14 * S], fill=RED + (255,))
    return im.resize((im.width // S, im.height // S), Image.LANCZOS)


def clock_state(t):
    """hands race toward midnight, freeze at 23:59 on 'вклалися'"""
    u = cl((t - T_CLOCK) / (wt('вклалися') - T_CLOCK))
    total = 23 * 60 + 59
    start = 19 * 60 + 40
    m = start + (total - start) * eo(u)
    hh, mm = int(m // 60), m % 60
    sec = (t * 2.0 * math.pi * 1.3) if u < 1 else 0.0
    return (hh, mm), sec


# ------------------------------------------------------------------ scenes
def scene_hook(t):
    f = grad_bg(REDF, 1650, 0.30).copy()
    f = dust(f, t, 70, 2, 0.35)
    # dynamic push-in on the character
    z = 0.88 + 0.26 * eo(t / 2.3)
    f = hero(f, t, [(0, 'facepalm'), (wt('що') - 0.1, 'shrug')], 540, 900, 0.0, T_CLOCK + 0.01, enter='cut', zoom=z, focus=0.28, bottom=H - 30)
    # real comments
    for ta, name, lines, av, cx, cy, rot in COMMENTS:
        if t < ta:
            continue
        p = eob((t - ta) / 0.35)
        o = 1 - ss(T_CLOCK - 0.25, T_CLOCK, t)
        im = comment_card(name, lines, av)
        f = over(f, im, cx + 8 * math.sin(t * 1.3 + cx), cy + (1 - p) * 60 + 5 * math.cos(t * 1.1 + cy), min(1, (t - ta) / 0.15) * o, scale=0.75 + 0.25 * p, shadow=0.8)
    if t > 0.3:
        f = title(f, T('КОМЕНТАРІ ПІД НАШИМИ ВІДЕО', 24, (150, 155, 165), 'inter', 'Bold', 4), 540, 640, t, 0.3, T_CLOCK, rise=0, shadow=0.4)
    # kinetic type
    f = title(f, T('ДРУЗІ,', 96, SILVER, tracking=8), 540, 185, t, wt('Друзі') - 0.03, mode='rise')
    f = title(f, metal_text('СОРІ,', 250), 540, 335, t, wt('сорі') - 0.03, mode='slam')
    words = [('ЩО', WHITE, 'що'), ('ТАК', WHITE, 'так'), ('ДОВГО...', RED, 'довго')]
    ims = [T(w, 118, c) for w, c, _ in words]
    tot = sum(im.width - 60 for im in ims) + 28 * (len(ims) - 1)
    x = 540 - tot / 2
    for (w, c, k), im in zip(words, ims):
        f = title(f, im, x + (im.width - 60) / 2, 555, t, wt(k) - 0.03, mode='pop', shadow=0.8)
        x += im.width - 60 + 28
    return f


def scene_clock(t):
    f = grad_bg(REDF, 1650, 0.22).copy()
    f = dust(f, t, 60, 3, 0.3)
    hm, sec = clock_state(t)
    u = t - T_CLOCK
    a = eob(u / 0.45)
    ck = clock_img(250, hm, sec)
    shake = 0
    if t > wt('сьогодні'):
        shake = 6 * math.exp(-(t - wt('сьогодні')) * 6) * math.sin(t * 70)
    f = glow_disc(f, 540 + shake, 820, 330, REDF, 0.12)
    f = over(f, ck, 540 + shake, 820, min(1, u / 0.15), scale=0.5 + 0.5 * a, shadow=0.8)
    f = title(f, T('ОБІЦЯЛИ', 150, WHITE, tracking=6), 540, 300, t, wt('казали') - 0.05, mode='rise')
    f = title(f, T('СЬОГОДНІ?', 170, RED, tracking=6), 540, 1175, t, wt('сьогодні') - 0.05, mode='slam')
    f = title(f, pill('9 ГРУДНЯ · ВІДКРИТТЯ DISCORD', 26, (16, 18, 22, 200), WHITE, (88, 101, 242, 255)), 540, 1310, t, wt('Discord') - 0.05, rise=12)
    f = hero(f, t, [(T_CLOCK, 'think'), (wt('сьогодні') - 0.05, 'skeptic')], 835, 560, T_CLOCK, T_SMUG + 0.01, enter='right', focus=0.3)
    return f


def scene_smug(t):
    f = grad_bg(REDF, 1500, 0.26).copy()
    f = dust(f, t, 60, 4, 0.3)
    # heh: comic push into the face
    zh = 1.0 + 0.42 * eo((t - T_HEH) / 0.22) if t >= T_HEH else 1.0 + 0.04 * ss(T_SMUG, T_HEH, t)
    f = hero(f, t, [(T_SMUG, 'smug'), (T_HEH - 0.02, 'thumbs')], 540, 920, T_SMUG, T_REV + 0.01, enter='cut', zoom=zh, focus=0.26, bottom=H - 30)
    tv = wt('вклалися')
    o = 1 - ss(T_HEH - 0.05, T_HEH + 0.1, t)
    if o > 0:
        f = title(f, T('ПО ЧАСУ', 104, SILVER, tracking=8), 540, 240, t, wt('По') - 0.05)
        if t >= tv - 0.05:
            u = t - tv + 0.05
            im = metal_text('ВКЛАЛИСЯ.', 200)
            f = over(f, im, 540, 410, min(1, u / 0.06) * o, scale=1 + 0.5 * (1 - eo(u / 0.16)), shadow=0.8)
            w = int(520 * eo((u - 0.1) / 0.35))
            f = bar(f, 540 - w // 2, 525, w, 9, RED, o)
        # mini clock frozen at 23:59
        hm, sec = clock_state(t)
        f = over(f, clock_img(80, hm, sec), 900, 640, o * eo((t - T_SMUG) / 0.3), shadow=0.6)
    if t >= T_HEH:
        u = t - T_HEH
        im = T('ХЕХ!', 140, RED, tracking=4).rotate(8, Image.BICUBIC, expand=True)
        f = over(f, im, 800, 470, min(1, u / 0.05) * (1 - ss(T_REV - 0.2, T_REV, t)), scale=0.6 + 0.4 * eob(u / 0.25), shadow=0.8)
    return f


def scene_reveal(t):
    k0 = ss(T_REV, T_REV + 0.3, t)
    drop = t >= T_OPEN
    f = grad_bg(REDF, 1900, 0.38, BLUF, 760, 0.0).copy() * (0.55 + 0.45 * ss(T_OPEN - 0.05, T_OPEN + 0.3, t))
    f = f * k0 + BLACK * (1 - k0)
    f = dust(f, t, 110, 5, 0.25 + 0.25 * drop, up=1.6)
    tn = wt('Ну')
    w = int(980 * eo((t - tn) / 0.9))
    if not drop:
        f = bar(f, 540 - w // 2, 1010, w, 3, RED, 0.9)
    to = wt('офіційний')
    f = title(f, T('ОФІЦІЙНИЙ', 50, SILVER, 'inter', 'Bold', 18), 540, 1090 if not drop else 1530, t, to - 0.03, rise=10, shadow=0.3)
    td = wt('Discord', 9.0)
    ly = 760 if not drop else 760 - 180 * eo((t - T_OPEN) / 0.35)
    ls = 1.0 if not drop else 1 - 0.18 * eo((t - T_OPEN) / 0.35)
    if t >= to:
        p = eo((t - to) / 0.5)
        f = glow_disc(f, 330, ly, 190, REDF, 0.25 * p)
        f = over(f, a_logo(int(250 * ls)), 330 - (1 - p) * 200, ly, p, blur=(1 - p) * 10, shadow=0.7)
    if t >= td:
        p = eo((t - td) / 0.45)
        f = glow_disc(f, 750, ly, 190, BLUF, (0.35 + 0.35 * drop) * p)
        f = over(f, dc_badge(int(250 * ls)), 750 + (1 - p) * 200, ly, p, blur=(1 - p) * 10, shadow=0.7)
        f = over(f, T('×', 90, SILVER, 'inter', 'Bold', 0), 540, ly - 6, p * 0.8)
    ta = wt('AZOVSTAL', 9.0)
    if not drop:
        f = mask_reveal(f, T('AZOVSTAL DAYZ', 64, WHITE, 'inter', 'Bold', 14), 540, 1160, t, ta - 0.03, 0.5)
    if drop:
        u = t - T_OPEN
        f = burst(f, t, T_OPEN, 540, 1000, 90, 11)
        f = over(f, metal_text('DISCORD', 236, tracking=10), 540, 900, min(1, u / 0.05), scale=1 + 0.45 * (1 - eo(u / 0.18)), shadow=0.85)
        u2 = u - 0.12
        if u2 > 0:
            f = over(f, T('ВІДКРИТО', 196, RED, tracking=10), 540, 1120, min(1, u2 / 0.05), scale=1 + 0.45 * (1 - eo(u2 / 0.18)), shadow=0.85)
            w = int(700 * eo(u2 / 0.4))
            f = bar(f, 540 - w // 2, 1240, w, 6, WHITE, 0.5)
        f = title(f, T('AZOVSTAL DAYZ · OFFICIAL COMMUNITY', 30, SILVER, 'inter', 'Bold', 8), 540, 1300, t, T_OPEN + 0.35, rise=10, shadow=0.3)
        # light sweep over metal title
        sw = (t - T_OPEN - 0.3) / 0.7
        if 0 < sw < 1:
            yy, xx = np.mgrid[780:1020, 80:1000].astype(np.float32)
            pos = (xx - 80 + 0.4 * (yy - 780)) / 1000
            f[780:1020, 80:1000] += np.exp(-((pos - sw * 1.3 + 0.15) / 0.04) ** 2)[..., None] * 0.18
    return f


def scene_ui(t):
    f = ui_bg(t)
    f = dust(f, t, 50, 6, 0.2)
    u = t - T_UI
    k = max(i for i, b in enumerate(UIB) if t >= b[0])
    tb, head, tag, rows, _, pose = UIB[k]
    nxt = UIB[k + 1][0] if k + 1 < len(UIB) else T_ATM
    if k == 0:
        # branded welcome: real embeds fly in with depth
        p1 = eo(u / 0.5); p2 = eo((u - 0.18) / 0.5)
        o = 1 - ss(nxt - 0.15, nxt + 0.1, t)
        ban = crop_card('about', (143, 228, 309, 326), 760)
        f = over(f, persp(ban, 10 * (1 - p1) + 2 * math.sin(u)), 520, 640 + (1 - p1) * 120, p1 * o, shadow=0.8)
        emb = crop_card('welcome', (198, 437, 427, 654), 640)
        f = over(f, persp(emb, -14 * (1 - p2) - 3), 600, 960 + (1 - p2) * 140, p2 * o, shadow=0.85)
        f = title(f, T('ЛАСКАВО ПРОСИМО', 104, WHITE, tracking=6), 540, 250, t, T_UI + 0.05, nxt, mode='rise')
        f = title(f, pill('# вітання', 30, (16, 18, 22, 200), WHITE, BLURPLE + (255,)), 540, 370, t, T_UI + 0.2, nxt, rise=10)
    else:
        pin = eo((t - UIB[1][0]) / 0.5)
        pan, _ = ui_panel(t)
        pan = padim(pan, 36)
        yaw = 7 * (1 - pin) + 1.6 * math.sin(u * 0.8)
        f = over(f, persp(pan, yaw, -2.5), 540 + (1 - pin) * 300, PCY + (1 - pin) * 80, pin, shadow=0.9)
        # headline + channel tag (kinetic, synced to the beat)
        hs = 150 if len(head) < 10 else 128
        f = title(f, T(head, hs, WHITE, tracking=6), 540, 300, t, tb, nxt, mode='pop' if k % 2 else 'rise')
        if t > tb:
            w = int(200 * eo((t - tb - 0.1) / 0.35))
            f = bar(f, 540 - w // 2, 300 + hs * 0.55, w, 8, RED, 1 - ss(nxt - 0.18, nxt, t))
        f = title(f, pill(tag, 28, (16, 18, 22, 210), WHITE, (BLURPLE if 'голос' in tag else RED) + (255,)), 540, 470, t, tb + 0.12, nxt, rise=10)
        # floating real "про-проєкт" banner during the development beat
        if UIB[1][0] <= t < UIB[2][0]:
            q = eo((t - UIB[1][0] - 0.3) / 0.45) * (1 - ss(UIB[2][0] - 0.2, UIB[2][0], t))
            f = over(f, persp(crop_card('about', (143, 228, 309, 326), 420), -12), 790, 1150 + (1 - q) * 80, q, shadow=0.8)
    # presenter
    poses = [(b[0], b[5]) for b in UIB]
    f = hero(f, t, poses, 250, 600, T_UI + 0.2, T_ATM, enter='left', focus=0.3)
    return f


def scene_atm(t):
    lt = t - T_ATM
    bg = R3.render_scene('indus', t, lt + 3.0)
    lum = bg.mean(-1, keepdims=True)
    f = (lum * 0.35 + bg * 0.65) * 0.9
    f = f * np.array([0.95, 0.98, 1.05], np.float32)
    yy = np.linspace(0, 1, H, dtype=np.float32)[:, None, None]
    f = f * (1 - 0.6 * np.clip(1 - yy / 0.4, 0, 1)) + REDF * 0.10 * np.exp(-((yy - 0.62) / 0.1) ** 2)
    if lt < 0.35:  # whip from UI
        f = f * ease(lt / 0.35)
    # survivor in the foreground, rim lit, looking forward
    f = hero(f, t, [(T_ATM, 'serious')], 540, 880, T_ATM, T_CTA + 0.01, enter='bottom', focus=0.3, dark=0.35, zoom=1.0 + 0.05 * ease(lt / 5))
    f = title(f, T('ПОПЕРЕДУ', 92, SILVER, tracking=14), 540, 290, t, wt('Попереду') - 0.05, wt('але', T_ATM) + 0.4)
    f = title(f, T('БАГАТО ЦІКАВОГО', 124, WHITE, tracking=6), 540, 420, t, wt('багато') - 0.05, wt('але', T_ATM) + 0.4)
    # "ЦЕ ЛИШЕ ПОЧАТОК." appears gradually
    t1 = wt('але', T_ATM) + 0.45
    f = mask_reveal(f, T('ЦЕ ЛИШЕ', 120, WHITE, tracking=10), 540, 300, t, t1, 0.8)
    f = mask_reveal(f, metal_text('ПОЧАТОК.', 196, tracking=8, tint=(1.0, 0.33, 0.36)), 540, 470, t, t1 + 0.55, 1.1)
    if t > T_LIM:
        f = glow_disc(f, 540, 470, 260, REDF, 0.10 * ss(T_LIM, T_LIM + 0.6, t))
    f = title(f, pill('DISCORD ВІДКРИТО · ІГРОВІ СЕРВЕРИ В РОЗРОБЦІ', 22, (16, 18, 22, 190), (200, 205, 212), (255, 255, 255, 70)), 540, 640, t, t1 + 1.2, rise=8, shadow=0.3)
    return f


def scene_cta(t):
    lt = t - T_CTA
    f = grad_bg(REDF, 1750, 0.30, BLUF, 300, 0.20).copy()
    f = dust(f, t, 90, 8, 0.35)
    if lt < 0.25:
        f = f * ease(lt / 0.25) + 0.15 * (1 - ease(lt / 0.25))
    # logos
    p = eob(lt / 0.5)
    f = glow_disc(f, 380, 250, 150, REDF, 0.18 * min(1, lt / 0.5))
    f = glow_disc(f, 700, 250, 150, BLUF, 0.30 * min(1, lt / 0.5))
    bob = 6 * math.sin(t * 2.0)
    f = over(f, a_logo(190), 380, 250 + bob, min(1, lt / 0.2), scale=0.6 + 0.4 * p, shadow=0.7)
    f = over(f, dc_badge(190), 700, 250 - bob, min(1, (lt - 0.08) / 0.2) if lt > 0.08 else 0, scale=0.6 + 0.4 * eob((lt - 0.08) / 0.5), shadow=0.7)
    f = over(f, T('×', 70, SILVER, 'inter', 'Bold', 0), 540, 246, min(1, lt / 0.3) * 0.8)
    f = title(f, T('ПРИЄДНУЙСЯ ДО', 84, SILVER, tracking=10), 540, 445, t, T_CTA + 0.2)
    f = title(f, metal_text('AZOVSTAL', 176, tracking=12), 540, 585, t, T_CTA + 0.35, mode='slam')
    # sweep across AZOVSTAL every ~2.5 s
    sw = ((t - T_CTA - 1.0) % 2.6) / 0.8
    if t > T_CTA + 1.0 and sw < 1:
        yy, xx = np.mgrid[500:670, 150:930].astype(np.float32)
        pos = (xx - 150 + 0.4 * (yy - 500)) / 850
        f[500:670, 150:930] += np.exp(-((pos - sw * 1.3 + 0.15) / 0.035) ** 2)[..., None] * 0.14
    # real profile bio with the link
    tp = wt('Посилання') - 0.1
    if t >= tp:
        q = eo((t - tp) / 0.45)
        bio = crop_card('profile', (30, 578, 760, 826), 760, radius=26)
        f = over(f, bio, 540, 850 + (1 - q) * 80, q, shadow=0.8)
        # highlight the link line (bottom row of the bio)
        hl = eo((t - tp - 0.5) / 0.4)
        if hl > 0:
            x0 = 540 - 380 + 14; y0 = 850 + bio.height / 2 - 36 - 66
            ww = int(560 * hl)
            ov = np.zeros((70, ww, 3), np.float32)
            f[int(y0):int(y0) + 4, int(x0):int(x0) + ww] = REDF
            f[int(y0) + 62:int(y0) + 66, int(x0):int(x0) + ww] = REDF
    ta = wt('шапці') - 0.15
    if t >= ta:
        q = eo((t - ta) / 0.35)
        im = pill('ПОСИЛАННЯ В ШАПЦІ ПРОФІЛЮ', 44, RED + (255,), WHITE, None, 'oswald', 'Bold', 4, 34)
        f = over(f, im, 540, 1050 + (1 - q) * 30, q, scale=0.85 + 0.15 * eob((t - ta) / 0.35), shadow=0.7)
        # bouncing arrow pointing up to the bio
    poses = [(T_CTA, 'wave'), (wt('Чекаємо') - 0.08, 'thumbs'), (VO_END + 0.6, 'wave')]
    f = hero(f, t, poses, 540, 740, T_CTA + 0.1, DUR + 1, enter='bottom', focus=0.3)
    return f


FN = {'hook': scene_hook, 'clock': scene_clock, 'smug': scene_smug, 'reveal': scene_reveal, 'ui': scene_ui, 'atm': scene_atm, 'cta': scene_cta}
CAPY = {'hook': 1620, 'clock': 1430, 'smug': 1620, 'reveal': 1560, 'ui': 1330, 'atm': 1590, 'cta': 1165}

# audio accents
for _w in ['сорі', 'що', 'так', 'довго']:
    acc(wt(_w), 'tick')
acc(T_CLOCK, 'whoosh'); acc(wt('казали') - 0.05, 'tick'); acc(wt('сьогодні') - 0.05, 'hit')
acc(T_SMUG, 'whoosh'); acc(wt('вклалися') - 0.03, 'stamp'); acc(T_HEH, 'heh')
acc(T_REV, 'riser'); acc(wt('офіційний'), 'soft'); acc(wt('Discord', 9.0), 'soft'); acc(T_OPEN, 'drop')
for b in UIB:
    acc(b[0], 'whoosh' if b is UIB[0] else 'swipe'); acc(b[0] + 0.62, 'click')
acc(T_ATM, 'boom'); acc(wt('але', T_ATM) + 0.45, 'soft'); acc(wt('але', T_ATM) + 1.0, 'hit')
acc(T_CTA, 'whoosh'); acc(T_CTA + 0.35, 'impact'); acc(wt('Посилання') - 0.1, 'swipe'); acc(wt('шапці') - 0.15, 'click')
acc(wt('Чекаємо') - 0.08, 'tick'); acc(VO_END + 0.5, 'logo')

VIG = None
GRAIN = None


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
    if not (T_HEH - 0.05 < t < T_REV):
        f = R4.captions(f, t, CAPY[name])
    # flashes & shakes
    for tf, k in [(T_OPEN, 0.55), (T_UI, 0.15), (T_CTA, 0.12), (T_HEH, 0.08)]:
        if tf - 0.01 <= t < tf + 0.2:
            f = f + (1 - (t - tf) / 0.2) * k
    sh = 0
    if T_OPEN <= t < T_OPEN + 0.45:
        sh = 16 * math.exp(-(t - T_OPEN) * 8)
    if wt('сьогодні') <= t < wt('сьогодні') + 0.3:
        sh = 6 * math.exp(-(t - wt('сьогодні')) * 10)
    if sh > 0.5:
        r = np.random.default_rng(i)
        dx, dy = int(r.uniform(-sh, sh)), int(r.uniform(-sh, sh))
        f = np.roll(f, (dy, dx), (0, 1))
    f = f + GRAIN[i % 8] * 0.016
    if t < 0.08:
        f = f * ss(0, 0.08, t)
    if t > DUR - 0.3:
        f = f * (1 - ss(DUR - 0.3, DUR, t)) + BLACK * ss(DUR - 0.3, DUR, t)
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/chunk_{k:02d}.mp4"
    p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                          '-c:v', 'libx264', '-preset', 'medium', '-crf', '14', '-pix_fmt', 'yuv420p', out], stdin=subprocess.PIPE)
    t0 = time.time()
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
        if (i - i0) % 120 == 0:
            print(f"[{k}] {i - i0}/{i1 - i0} {time.time() - t0:.0f}s", flush=True)
    p.stdin.close(); p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts); t0 = time.time()
            Image.fromarray(frame(int(round(tt * FPS)))).save(f"{OUT}/still_{tt:05.2f}.jpg", quality=88)
            print('saved', tt, f"{time.time() - t0:.1f}s", flush=True)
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
