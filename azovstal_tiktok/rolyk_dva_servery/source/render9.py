"""AZOVSTAL DAYZ — TWO SERVERS ANNOUNCEMENT (1PP / 3PP).
  python3 render9.py still 1.0 5.0 ...
  python3 render9.py full 4
"""
import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import font, W, H
import render4 as R4
import render8 as R8
from engine8 import Cam
from render3 import text_img, over, logo_frame
from timeline9 import *

R4.CHUNKS = CHUNKS
R4.HOT = HOT
WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out9"
WHITE = (236, 238, 240)
STEEL = (178, 186, 196)
RED = (181, 31, 43)
REDF = np.array(RED, np.float32) / 255
GRAPH = np.array([41, 45, 52], np.float32) / 255
DARK = np.array([16, 18, 22], np.float32) / 255
COLD = np.array([120, 150, 185], np.float32) / 255


def cl(x, a=0.0, b=1.0):
    return min(b, max(a, x))


def ease(u):
    u = cl(u); return u * u * (3 - 2 * u)


def eo(u):
    u = cl(u); return 1 - (1 - u) ** 3


def ss(a, b, t):
    return ease((t - a) / (b - a)) if b > a else float(t >= a)


SCENES = [('hook', 0.0, T_1PP), ('p1', T_1PP, T_3PP), ('p3', T_3PP, T_VS), ('vs', T_VS, T_DIFF), ('diff', T_DIFF, T_ANN),
          ('ann', T_ANN, T_C1), ('c1', T_C1, T_C2), ('c2', T_C2, T_BOTH), ('both', T_BOTH, T_FIN), ('fin', T_FIN, T_LOGO), ('logo', T_LOGO, DUR + 1)]
ACCENTS = []   # (time, kind) — read by audio9


def acc(t, kind='tick'):
    ACCENTS.append((round(t, 3), kind))


# ---------------------------------------------------------------- backgrounds
_C = {}


def cache(key, fn):
    if key not in _C:
        _C[key] = fn()
    return _C[key]


def grad_bg(tint_l=COLD, tint_r=COLD, k=0.18):
    def mk():
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        base = DARK + (GRAPH - DARK) * np.clip(1 - yy / H * 0.9, 0, 1)[..., None] * 0.8
        gl = np.exp(-(((xx - 160) / 520) ** 2 + ((yy - 700) / 900) ** 2))[..., None]
        gr = np.exp(-(((xx - 920) / 520) ** 2 + ((yy - 700) / 900) ** 2))[..., None]
        f = base + gl * tint_l * k + gr * tint_r * k
        return f.astype(np.float32)
    return cache(('grad', tuple(tint_l), tuple(tint_r), k), mk)


def dust(f, t, n=90, seed=1, op=0.5):
    r = np.random.default_rng(seed)
    P = r.uniform(0, 1, (n, 4))
    lay = Image.new('L', (W // 2, H // 2), 0); d = ImageDraw.Draw(lay)
    for x0, y0, z, ph in P:
        x = (x0 * W + 14 * math.sin(t * 0.4 + ph * 6) + t * 6 * z) % W / 2
        y = (y0 * H - t * (8 + 22 * z)) % H / 2
        s = 0.6 + 1.6 * z
        d.ellipse([x - s, y - s, x + s, y + s], fill=int(120 + 120 * z))
    lay = lay.filter(ImageFilter.GaussianBlur(1.0)).resize((W, H), Image.BILINEAR)
    a = np.asarray(lay, np.float32)[..., None] / 255 * op
    return f * (1 - a) + np.array([0.85, 0.9, 1.0], np.float32) * a


def rays(f, t, cx=540, op=0.25):
    def mk():
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        ang = np.arctan2(xx - cx, yy + 300)
        return ang, np.clip(1 - yy / 1500, 0, 1)
    ang, fall = cache(('rays', cx), mk)
    v = (0.5 + 0.5 * np.sin(ang * 22 + t * 0.6)) * (0.5 + 0.5 * np.sin(ang * 9 - t * 0.35))
    v = (v ** 3 * fall * op)[..., None]
    return f + v * np.array([0.75, 0.85, 1.0], np.float32)


Q = 0.55


def world_frame(kind, t, lt):
    RW, RH = int(W * Q), int(H * Q)
    if kind == 'pov':
        u = lt
        ph = t * 1.9 * 2 * math.pi
        by = 0.03 * abs(math.sin(ph / 2)) - 0.015
        cam = Cam(0.5, 1.68 + by, 3.0 + 1.5 * u, 6 * math.sin(u * 0.55) + 0.4 * math.sin(ph / 4), -3 + by * 6, 0.4 * math.sin(ph / 2), 62)
        img = R8.world('village').render(cam, RW, RH, t)
    else:  # third person: camera behind & above the survivor walking along the road
        u = lt
        cam = Cam(-46 + 1.7 * u, 2.45, -1.6, 84 + 2 * math.sin(u * 0.4), -7.5, 0.0, 60)
        img = R8.world('road').render(cam, RW, RH, t)
    im = Image.fromarray((np.clip(img, 0, 1) * 255).astype(np.uint8)).resize((W, H), Image.BILINEAR)
    return np.asarray(im, np.float32) / 255


def grade_bg(f, dim=0.55, blur=0):
    if blur:
        f = np.asarray(Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(blur)), np.float32) / 255
    lum = f.mean(-1, keepdims=True)
    f = lum * 0.45 + f * 0.55            # desaturate to muted cold
    f = f * np.array([0.93, 0.98, 1.06], np.float32)
    return f * dim + DARK * (1 - dim) * 0.6


def silhouette():
    def mk():
        im = R8.survivor(shovel=False)
        a = np.asarray(im, np.float32) / 255
        al = a[..., 3]
        rim = np.clip(al - np.roll(np.roll(al, 5, 1), 4, 0), 0, 1)
        rgb = np.zeros_like(a[..., :3]) + np.array([0.07, 0.08, 0.09])
        rgb += rim[..., None] * np.array([0.55, 0.62, 0.72])
        out = np.dstack([rgb, al])
        img = Image.fromarray((out * 255).astype(np.uint8), 'RGBA')
        s = 820 / img.height
        return img.resize((int(img.width * s), 820), Image.LANCZOS)
    return cache('sil', mk)


# ---------------------------------------------------------------- characters
_CH = {}


def char_img(folder, pose, hpx):
    key = (folder, pose, hpx)
    if key not in _CH:
        im = Image.open(f"{WD}/assets/{folder}/{pose}.png").convert('RGBA')
        im = im.crop(im.getbbox())
        s = hpx / im.height
        im = im.resize((int(im.width * s), hpx), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.2, 40, 2))
        a = np.asarray(im, np.float32) / 255
        al = a[..., 3]
        rim = np.clip(al - np.roll(al, -5, 1), 0, 1)
        rim2 = np.clip(al - np.roll(al, 5, 1), 0, 1)
        a[..., :3] = np.clip(a[..., :3] + rim[..., None] * np.array([0.55, 0.62, 0.72]) * 0.35 + rim2[..., None] * REDF * 0.25, 0, 1)
        _CH[key] = Image.fromarray((a * 255).astype(np.uint8), 'RGBA')
    return _CH[key]


def venv_build():
    from scipy.io import wavfile
    n = int(DUR * FPS) + 3
    e = np.zeros(n)
    for c, at in VOICE:
        sr, x = wavfile.read(f"{WD}/tts9/{c}.wav")
        x = x.astype(np.float32) / 32768
        hop = sr / FPS * TEMPO
        for i in range(int(len(x) / hop)):
            j = int(at * FPS) + i
            if 0 <= j < n:
                e[j] = max(e[j], np.sqrt((x[int(i * hop):int((i + 1) * hop)] ** 2).mean()))
    e = e / (e.max() + 1e-9)
    return np.convolve(e, np.ones(3) / 3, 'same')


VENV = venv_build()

# slots: (t0, t1, [(t_switch, folder, pose)], cx, hpx, enter_from)
CAST = [
    (0.0, T_1PP, [(0.0, 'hero2', 'crossed')], 285, 860, 'bottom'),
    (0.12, T_1PP, [(0.12, 'hero3', 'smug')], 805, 860, 'bottom'),
    (T_1PP, T_3PP, [(T_1PP, 'hero2', 'crossed'), (wt('тактичний') - 0.1, 'hero2', 'angry')], 790, 860, 'right'),
    (T_3PP, T_VS, [(T_3PP, 'hero3', 'smug'), (wt('третьою') - 0.1, 'hero3', 'laugh')], 800, 860, 'right'),
    (T_VS, T_DIFF, [(T_VS, 'hero2', 'annoyed'), (wt('правий') - 0.05, 'hero2', 'angry')], 275, 820, 'left'),
    (T_VS, T_DIFF, [(T_VS, 'hero3', 'offended'), (wt('правий') + 0.1, 'hero3', 'doubt')], 805, 820, 'right'),
    (T_DIFF + 0.05, T_ANN - 0.05, [(T_DIFF + 0.05, 'hero', 'shrug')], 540, 1000, 'cut'),
    (T_FIN, T_LOGO, [(T_FIN, 'hero2', 'think'), (wt('Пиши') - 0.1, 'hero2', 'laugh')], 540, 880, 'bottom'),
]


def cast(f, t, i):
    ve = VENV[min(i, len(VENV) - 1)]
    for t0, t1, poses, cx, hpx, ent in CAST:
        if not (t0 <= t < t1):
            continue
        ts, fo, pose = [p for p in poses if t >= p[0]][-1]
        im = char_img(fo, pose, hpx)
        u = t - t0
        if ent == 'cut':
            pin = 1.0
        else:
            pin = eo(u / 0.4)
        pop = math.exp(-(t - ts) * 10) * 0.05 if ts > t0 else 0
        out = ss(t1 - 0.22, t1, t) if t1 < DUR else 0
        sc = 1 + pop + 0.012 * ve + 0.008 * math.sin(t * 1.8 + cx)
        x = cx; y = H + 30 - im.height * sc / 2 + 4 * math.sin(t * 1.6 + cx * 0.01) - 8 * ve
        if ent == 'bottom':
            y += (1 - pin) * 500
        elif ent == 'right':
            x += (1 - pin) * 600
        elif ent == 'left':
            x -= (1 - pin) * 600
        y += out * 700
        if t0 == T_VS:  # comic tension: lean to the centre + shake on 'правий'
            lean = ss(T_VS + 0.3, T_DIFF, t) * 40
            x += lean if cx < 540 else -lean
            if t > wt('правий'):
                r = np.random.default_rng(int(t * FPS) + cx)
                x += r.uniform(-5, 5); y += r.uniform(-4, 4)
        f = over(f, im, x, y, 1.0 - out * 0.3, scale=sc, shadow=0.6)
    return f


# ---------------------------------------------------------------- typography helpers
def title(f, txt, size, col, cx, cy, t, t0, t1=None, var='Bold', tracking=6, fnt='oswald', rise=26, shadow=0.75, left=False):
    if t < t0:
        return f
    u = t - t0
    a = eo(u / 0.32)
    if t1 is not None:
        a *= 1 - ss(t1 - 0.2, t1, t)
    if a <= 0.01:
        return f
    im = text_img(txt, fnt, size, var, tracking, col)
    x = cx + im.width / 2 if left else cx
    return over(f, im, x - (1 - a) * (30 if left else 0), cy + (1 - a) * rise, a, blur=(1 - eo(u / 0.25)) * 6, shadow=shadow)


def bar(f, x0, y0, w, h, col, a=1.0):
    if w < 1 or a <= 0:
        return f
    f[int(y0):int(y0 + h), int(x0):int(x0 + w)] = f[int(y0):int(y0 + h), int(x0):int(x0 + w)] * (1 - a) + np.array(col, np.float32) / 255 * a
    return f


def pill(txt, size=22, fill=(16, 18, 22, 150), col=WHITE, border=None):
    def mk():
        tx = text_img(txt, 'inter', size, 'SemiBold', 3, col, pad=14)
        can = Image.new('RGBA', (tx.width + 24, tx.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        d.rounded_rectangle([0, 9, can.width - 1, can.height - 9], (can.height - 18) // 2, fill=fill, outline=border, width=2 if border else 0)
        can.alpha_composite(tx, (12, 0))
        return can
    return cache(('pill', txt, size, fill, col, border), mk)


def recon(f, t, a=1.0):
    return over(f, pill('РЕКОНСТРУКЦІЯ · НЕ ІГРОВИЙ ЗАПИС'), 540, 210, 0.9 * a)


def list_rows(f, t, head, rows, x0, y0):
    """head = (txt, t0); rows = [(txt, t0)]"""
    txt, th = head
    f = title(f, txt, 230, WHITE, x0, y0, t, th, left=True, tracking=4)
    if t >= th:
        w = int(160 * eo((t - th) / 0.4))
        f = bar(f, x0 + 8, y0 + 120, w, 8, RED)
    for k, (rt, t0) in enumerate(rows):
        yy = y0 + 230 + k * 112
        if t >= t0:
            p = eo((t - t0) / 0.3)
            f = bar(f, x0 + 8, yy - 34, 6, 68 * p, WHITE, 0.9)
        f = title(f, rt, 78, WHITE, x0 + 30, yy, t, t0, left=True, tracking=4, rise=0)
    return f


# ---------------------------------------------------------------- server cards
def card_img(num, badge, sub, bullets, wpx=900, compact=False):
    key = ('card', num, compact)
    if key in _C:
        return _C[key]
    S = 2
    hpx = 560 if compact else 900
    im = Image.new('RGBA', (wpx * S, hpx * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, wpx * S - 1, hpx * S - 1], 34 * S, fill=(18, 20, 25, 222), outline=(255, 255, 255, 46), width=2 * S)
    d.rounded_rectangle([0, 0, wpx * S - 1, hpx * S - 1], 34 * S, outline=None)
    d.rectangle([56 * S, 0, 200 * S, 6 * S], fill=RED + (255,))
    im = im.resize((wpx, hpx), Image.LANCZOS)
    pad = 56
    if compact:
        t1 = text_img(f'AZOVSTAL #{num}', 'oswald', 64, 'Bold', 3, WHITE, pad=8)
        im.alpha_composite(t1, (pad - 8, 48))
        b = badge_img(badge, 52)
        im.alpha_composite(b, (pad, 150))
        t2 = text_img('VANILLA+', 'inter', 26, 'Bold', 5, STEEL, pad=8)
        im.alpha_composite(t2, (pad - 8, 268))
        d = ImageDraw.Draw(im)
        d.line([(pad, 330), (wpx - pad, 330)], fill=(255, 255, 255, 40), width=2)
        for k, line in enumerate(bullets):
            tx = text_img(line, 'inter', 27, 'SemiBold', 1, WHITE, pad=8)
            d.rectangle([pad, 372 + k * 52, pad + 10, 382 + k * 52], fill=(200, 206, 214, 255))
            im.alpha_composite(tx, (pad + 24, 356 + k * 52))
    else:
        t1 = text_img(f'AZOVSTAL #{num}', 'oswald', 104, 'Bold', 4, WHITE, pad=8)
        im.alpha_composite(t1, (pad - 8, 52))
        b = badge_img(badge, 74)
        im.alpha_composite(b, (wpx - pad - b.width, 78))
        t2 = text_img(sub, 'inter', 34, 'Bold', 6, STEEL, pad=8)
        im.alpha_composite(t2, (pad - 8, 220))
        ImageDraw.Draw(im).line([(pad, 300), (wpx - pad, 300)], fill=(255, 255, 255, 40), width=2)
    _C[key] = im
    return im


def badge_img(txt, size):
    def mk():
        tx = text_img(txt, 'oswald', size, 'Bold', 3, WHITE, pad=6)
        can = Image.new('RGBA', (tx.width + 40, tx.height + 8), (0, 0, 0, 0))
        ImageDraw.Draw(can).rounded_rectangle([0, 0, can.width - 1, can.height - 1], 14, outline=(236, 238, 240, 230), width=3)
        can.alpha_composite(tx, (20, 4))
        return can
    return cache(('badge', txt, size), mk)


def bullet_row(txt):
    def mk():
        tx = text_img(txt, 'inter', 42, 'SemiBold', 1, WHITE, pad=8)
        can = Image.new('RGBA', (tx.width + 40, tx.height), (0, 0, 0, 0))
        ImageDraw.Draw(can).rectangle([0, tx.height // 2 - 6, 12, tx.height // 2 + 6], fill=(200, 206, 214, 255))
        can.alpha_composite(tx, (32, 0))
        return can
    return cache(('brow', txt), mk)


CARD = {1: ('1PP', 'ХАРДКОРНЕ ЗАНУРЕННЯ', ['Виключно перша особа', 'Реалістичні перестрілки', 'Обмежений огляд', 'Тактичний PvP']),
        2: ('3PP', 'КЛАСИЧНИЙ КОМФОРТ DAYZ', ['Перша та третя особа', 'Вільне перемикання камери', 'Зручний огляд персонажа', 'Класичний PvP'])}


def sweep(f, x0, y0, w, h, t, t0, dur=0.9, op=0.22):
    if not (t0 <= t < t0 + dur):
        return f
    u = (t - t0) / dur
    yy, xx = np.mgrid[int(y0):int(y0 + h), int(x0):int(x0 + w)].astype(np.float32)
    pos = ((xx - x0) + 0.5 * (yy - y0)) / (w + 0.5 * h)
    band = np.exp(-((pos - (u * 1.4 - 0.2)) / 0.05) ** 2)[..., None] * op
    f[int(y0):int(y0 + h), int(x0):int(x0 + w)] += band
    return f


def server_card(f, t, num, t0, t1, cx=540, cy=900):
    badge, sub, bl = CARD[num]
    im = card_img(num, badge, sub, bl)
    u = t - t0
    a = eo(u / 0.45)
    out = ss(t1 - 0.3, t1, t) if t1 else 0
    x = cx + (1 - a) * 120 - out * 700
    y = cy + (1 - a) * 40
    f = over(f, im, x, y, a * (1 - out * 0.8), shadow=0.7)
    left = x - im.width / 2
    top = y - im.height / 2
    for k, line in enumerate(bl):
        tb = t0 + 0.55 + k * 0.32
        if t >= tb:
            p = eo((t - tb) / 0.3)
            r = bullet_row(line)
            f = over(f, r, left + 56 + r.width / 2 + (1 - p) * 30, top + 380 + k * 100, p * (1 - out))
    f = over(f, pill('VANILLA+', 24, (236, 238, 240, 30), WHITE, (236, 238, 240, 120)), left + 56 + 90, top + im.height - 80, a * (1 - out))
    f = over(f, pill('У РОЗРОБЦІ · ДАТУ НЕ ОГОЛОШЕНО', 22, (181, 31, 43, 70), WHITE, (181, 31, 43, 220)), left + im.width - 56 - 225, top + im.height - 80, a * (1 - out))
    if out == 0:
        f = sweep(f, max(0, left), max(0, top), im.width, im.height, t, t0 + 0.4, 1.0, 0.12)
    return f


# ---------------------------------------------------------------- scenes
def scene_bg(name, t, lt):
    if name == 'hook':
        f = grad_bg(COLD, np.array([150, 160, 175], np.float32) / 255, 0.22).copy()
        f = dust(f, t, op=0.35)
        # divider
        a = eo((t - 0.15) / 0.4)
        h = int(1100 * a)
        f = bar(f, 538, 1920 - h, 4, h, WHITE, 0.25)
        return f
    if name in ('p1', 'p3'):
        if name == 'p1':
            f = grade_bg(world_frame('pov', t, t - T_1PP), 0.62, 1)
        else:
            f = grade_bg(world_frame('tpp', t, t - T_3PP), 0.62, 1)
            sil = silhouette()
            u = t - T_3PP
            bob = 6 * abs(math.sin(u * 1.7 * math.pi))
            f = over(f, sil, 340 + 3 * math.sin(u * 1.7 * math.pi), H + 60 - sil.height / 2 - bob, 0.95, shadow=0.4)
            # smooth transition from POV
            if t < T_3PP + 0.45:
                g = grade_bg(world_frame('pov', t, t - T_1PP), 0.62, 1)
                k = ease((t - T_3PP) / 0.45)
                f = g * (1 - k) + f * k
        yy = np.linspace(0, 1, H, dtype=np.float32)[:, None, None]
        f = f * (1 - 0.55 * np.clip(1 - yy / 0.45, 0, 1))  # darker top for text
        return f
    if name == 'vs':
        def mk():
            yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
            L = DARK + (GRAPH - DARK) * 0.9 + np.exp(-(((xx - 270) / 420) ** 2 + ((yy - 900) / 800) ** 2))[..., None] * COLD * 0.25
            R = DARK + (GRAPH - DARK) * 0.7 + np.exp(-(((xx - 810) / 420) ** 2 + ((yy - 900) / 800) ** 2))[..., None] * np.array([0.6, 0.62, 0.66], np.float32) * 0.25
            return np.where((xx < 540)[..., None], L, R).astype(np.float32)
        f = cache('vsbg', mk).copy()
        f = over(f, text_img('1PP', 'oswald', 300, 'Bold', 6, (236, 238, 240)), 270, 760, 0.07)
        f = over(f, text_img('3PP', 'oswald', 300, 'Bold', 6, (236, 238, 240)), 810, 760, 0.07)
        f = bar(f, 538, 0, 4, H, WHITE, 0.18)
        return f
    if name == 'diff':
        return grad_bg(COLD, COLD, 0.06).copy()
    if name == 'ann':
        f = grad_bg(COLD, COLD, 0.10).copy()
        f = rays(f, t, 540, 0.10 * ss(T_ANN, T_ANN + 1.0, t))
        f = dust(f, t, 120, 4, 0.4)
        return f * ss(T_ANN - 0.05, T_ANN + 0.5, t) + DARK * (1 - ss(T_ANN - 0.05, T_ANN + 0.5, t))
    if name == 'c1':
        return grade_bg(world_frame('pov', t, t - T_C1 + 12), 0.5, 4)
    if name == 'c2':
        f = grade_bg(world_frame('tpp', t, t - T_C2 + 10), 0.5, 4)
        if t < T_C2 + 0.4:
            g = grade_bg(world_frame('pov', t, t - T_C1 + 12), 0.5, 4)
            k = ease((t - T_C2) / 0.4)
            f = g * (1 - k) + f * k
        return f
    if name == 'both':
        def mk():
            return grad_bg(COLD, COLD, 0.16).copy()
        f = cache('bothbg', mk).copy()
        f = dust(f, t, 80, 6, 0.3)
        return f
    if name in ('fin', 'logo'):
        f = grad_bg(COLD, np.array([150, 160, 175], np.float32) / 255, 0.18).copy()
        f = dust(f, t, 90, 8, 0.35)
        if name == 'logo':
            k = ss(T_LOGO, T_LOGO + 0.4, t)
            f = f * (1 - 0.6 * k) + DARK * 0.6 * k
        return f
    return grad_bg().copy()


def overlays(f, t, name):
    if name == 'hook':
        f = title(f, 'ДВА ТИПИ', 168, WHITE, 540, 330, t, 0.08)
        f = title(f, 'ГРАВЦІВ DAYZ', 112, STEEL, 540, 490, t, 0.32)
        tv = wt('два')
        f = over(f, badge_img('1PP', 64), 285, 990, eo((t - tv) / 0.3))
        f = over(f, badge_img('3PP', 64), 805, 990, eo((t - tv - 0.12) / 0.3))
    if name == 'p1':
        f = recon(f, t)
        f = list_rows(f, t, ('1PP', wt('першу')), [('ЗАНУРЕННЯ', wt('занурення')), ('РЕАЛІЗМ', wt('реалістичні')), ('ТАКТИЧНИЙ PVP', wt('тактичний'))], 70, 400)
    if name == 'p3':
        f = recon(f, t)
        f = list_rows(f, t, ('3PP', wt('Інші') + 0.1), [('КЛАСИЧНИЙ DAYZ', wt('класичний')), ('СВОБОДА', wt('можливістю')), ('КОМФОРТ', wt('перемикатися'))], 70, 400)
    if name == 'vs':
        u = t - T_VS
        a = eo(u / 0.18)
        sc = 1 + 0.5 * math.exp(-u * 9)
        f = over(f, text_img('VS', 'oswald', 250, 'Bold', 8, WHITE), 540, 560, a, scale=sc, shadow=0.9)
        f = title(f, '1PP', 96, WHITE, 270, 300, t, T_VS + 0.05)
        f = title(f, '3PP', 96, WHITE, 810, 300, t, T_VS + 0.12)
        tq = wt('правий')
        if t >= tq:
            f = over(f, text_img('ХТО ПРАВИЙ?', 'oswald', 84, 'Bold', 6, RED), 540, 720, eo((t - tq) / 0.2), scale=1 + 0.2 * math.exp(-(t - tq) * 10), shadow=0.8)
    if name == 'ann':
        lu = t - T_ANN
        a = eo((lu - 0.3) / 0.8)
        su = (lu - 1.3) / 1.1 if 1.3 <= lu <= 2.4 else ((t - wt('двох')) / 1.0 if 0 <= t - wt('двох') <= 1.0 else None)
        lg = logo_frame(380, su)
        f = over(f, lg, 540, 660 - 20 * (1 - a), a, blur=(1 - a) * 8, scale=1.0 + 0.04 * (1 - eo(lu / 4)), shadow=0.5)
        f = title(f, 'AZOVSTAL DAYZ', 44, STEEL, 540, 920, t, T_ANN + 0.9, tracking=14, fnt='inter', var='Bold')
        f = title(f, 'ДВА СЕРВЕРИ', 150, WHITE, 540, 1080, t, wt('двох') - 0.05)
        f = title(f, 'ОДИН ПРОЄКТ', 112, STEEL, 540, 1230, t, wt('проєкту') - 0.05)
        if t >= wt('двох'):
            w = int(240 * eo((t - wt('двох')) / 0.5))
            f = bar(f, 540 - w // 2, 1155, w, 6, RED)
        f = title(f, 'ЗАПУСК ПЛАНУЄТЬСЯ · ДАТУ ЩЕ НЕ ОГОЛОШЕНО', 22, (170, 176, 184), 540, 1340, t, wt('проєкту') + 0.3, fnt='inter', var='SemiBold', tracking=3, shadow=0.4)
    if name == 'c1':
        f = recon(f, t)
        f = server_card(f, t, 1, T_C1, T_C2, cy=880)
    if name == 'c2':
        f = recon(f, t)
        if t < T_C2 + 0.35:
            f = server_card(f, t, 1, T_C1, T_C2 + 0.35, cy=880)
        f = server_card(f, t, 2, T_C2 + 0.1, T_BOTH, cy=880)
    if name == 'both':
        u = t - T_BOTH
        for k, (num, x) in enumerate([(1, 290), (2, 790)]):
            badge, sub, bl = CARD[num]
            im = card_img(num, badge, sub, ['Однакові ігрові системи', 'Камера: ' + ('лише 1PP' if num == 1 else '1PP + 3PP')], 460, True)
            a = eo((u - 0.05 - k * 0.12) / 0.4)
            f = over(f, im, x, 900 + (1 - a) * 60, a, shadow=0.7)
        # bracket that unites both cards
        a = eo((t - wt('концепція') + 0.1) / 0.5)
        if a > 0:
            w = int(900 * a)
            f = bar(f, 540 - w // 2, 1210, w, 3, WHITE, 0.6)
            f = bar(f, 90, 1190, 3, 20 * a, WHITE, 0.6); f = bar(f, 987, 1190, 3, 20 * a, WHITE, 0.6)
            f = over(f, text_img('ОДИН ПРОЄКТ · РІЗНА ПЕРСПЕКТИВА', 'inter', 26, 'Bold', 6, STEEL), 540, 1262, a)
        seq = [('ДВА СЕРВЕРИ', wt('Два', T_BOTH)), ('ОДНАКОВИЙ VANILLA+', wt('Однаковий')), ('ОДНА КОНЦЕПЦІЯ', wt('Одна')), ('ДВІ ПЕРСПЕКТИВИ', wt('Дві'))]
        for k, (txt, ts) in enumerate(seq):
            te = seq[k + 1][1] - 0.05 if k + 1 < len(seq) else T_FIN + 0.2
            sz = 104 if len(txt) < 16 else 86
            f = title(f, txt, sz, WHITE if k % 2 == 0 else STEEL, 540, 420, t, ts - 0.05, te)
    if name == 'fin':
        f = title(f, 'А ТИ НА', 124, WHITE, 540, 290, t, T_FIN + 0.05)
        f = title(f, 'ЧИЄМУ БОЦІ?', 150, WHITE, 540, 440, t, T_FIN + 0.25)
        tb = wt('більше')
        if t >= tb - 0.1:
            a = eo((t - tb + 0.1) / 0.3)
            f = over(f, badge_img('1PP', 96), 380, 640, a, scale=1 + 0.15 * (1 - a))
            f = over(f, text_img('|', 'oswald', 110, 'Bold', 0, RED), 540, 636, a)
            f = over(f, badge_img('3PP', 96), 700, 640, a, scale=1 + 0.15 * (1 - a))
        tp = wt('Пиши')
        if t >= tp - 0.1:
            a = eo((t - tp + 0.1) / 0.3)
            f = over(f, text_img('ПИШИ В КОМЕНТАРЯХ', 'inter', 44, 'Bold', 8, WHITE), 540, 790, a * (0.8 + 0.2 * math.cos((t - tp) * 5)), shadow=0.7)
    if name == 'logo':
        u = t - T_LOGO
        a = eo(u / 0.5)
        su = (u - 0.45) / 0.9 if 0.45 <= u <= 1.35 else None
        f = over(f, logo_frame(420, su), 540, 820 - 20 * (1 - a), a, blur=(1 - a) * 8, shadow=0.5)
        f = title(f, 'AZOVSTAL', 110, WHITE, 540, 1130, t, T_LOGO + 0.2, tracking=10)
        f = title(f, 'DAYZ', 110, RED, 540, 1250, t, T_LOGO + 0.35, tracking=10)
    return f


CAPY = {'hook': 740, 'p1': 975, 'p3': 975, 'vs': 960, 'diff': 760, 'ann': 1460, 'c1': 1480, 'c2': 1480, 'both': 1480, 'fin': 935, 'logo': 1480}

# register accents for audio
for _t in [0.08, 0.32, wt('першу'), wt('занурення'), wt('реалістичні'), wt('тактичний'), wt('Інші') + 0.1, wt('класичний'), wt('можливістю'), wt('перемикатися'),
           wt('Два', T_BOTH), wt('Однаковий'), wt('Одна'), wt('Дві'), wt('більше'), wt('Пиши')]:
    acc(_t, 'tick')
for k in range(4):
    acc(T_C1 + 0.55 + k * 0.32, 'soft'); acc(T_C2 + 0.65 + k * 0.32, 'soft')
for _t in [T_1PP, T_3PP, T_C1, T_C2 + 0.1, T_BOTH, T_FIN]:
    acc(_t - 0.2, 'whoosh')
acc(T_VS, 'impact'); acc(wt('правий'), 'sting'); acc(T_DIFF, 'stop'); acc(wt('двох') - 0.05, 'boom'); acc(T_LOGO, 'logo')
acc(wt('Два', T_BOTH) - 0.02, 'hit')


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
        GRAIN = [r.standard_normal((H // 2, W // 2)).astype(np.float32).repeat(2, 0).repeat(2, 1)[..., None] for _ in range(6)]
    name = [s for s in SCENES if s[1] <= t < s[2]][0][0]
    f = scene_bg(name, t, t)
    f = f * VIG + DARK * (1 - VIG) * 0.5
    if name in ('hook', 'p1', 'p3', 'vs', 'diff', 'fin'):
        f = cast(f, t, i)
    f = overlays(f, t, name)
    if name != 'logo':
        f = R4.captions(f, t, CAPY[name])
    # cinematic flash into the announcement
    if T_ANN - 0.02 <= t < T_ANN + 0.18:
        f = f + (1 - (t - T_ANN) / 0.2) * 0.12
    f = f + GRAIN[i % 6] * 0.014
    if t < 0.12:
        f = f * ss(0, 0.12, t)
    if t > DUR - 0.4:
        f = f * (1 - ss(DUR - 0.4, DUR, t)) + DARK * ss(DUR - 0.4, DUR, t)
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/chunk_{k:02d}.mp4"
    p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                          '-c:v', 'libx264', '-preset', 'medium', '-crf', '14', '-pix_fmt', 'yuv420p', out], stdin=subprocess.PIPE)
    t0 = time.time()
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
        if (i - i0) % 60 == 0:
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
