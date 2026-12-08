"""AZOVSTAL DAYZ — MEMES #001 «Логіка онлайну в DayZ».
POV reconstruction (not gameplay footage). Usage:
  python3 render8.py still 3.2 10.1 ...     # full-res stills
  python3 render8.py preview [workers]      # 540x960 preview
  python3 render8.py full [workers]         # 1080x1920 final frames
"""
import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from engine8 import *
from gfx import font, W, H
from render3 import text_img, over, logo_frame

FPS = 30
DUR = 30.2
OUT = f"{WD}/out8"
WHITE = (236, 238, 240)
RED = (181, 31, 43)
REDF = np.array(RED, np.float32) / 255
DARK = np.array([16, 18, 22], np.float32) / 255


def ease(u):
    u = min(1.0, max(0.0, u)); return u * u * (3 - 2 * u)


def eo(u):
    u = min(1.0, max(0.0, u)); return 1 - (1 - u) ** 3


def lerp(a, b, u):
    return a + (b - a) * u


# ---------------------------------------------------------------- grounds
def _snow(X, Z, dist):
    fade = np.clip(1 - dist / 35, 0, 1); fade2 = np.clip(1 - dist / 160, 0, 1)
    n1 = samp(ntex(1), X * 24, Z * 24); n2 = samp(ntex(2), X * 3, Z * 3); n3 = samp(ntex(4), X * 0.3, Z * 0.3)
    v = 0.80 + 0.03 * n2 * fade2 + 0.03 * n3 + 0.02 * n1 * fade
    col = np.stack([v * 0.965, v * 0.985, v * 1.03], -1)
    nt = samp(ntex(6), X * 900, Z * 900)
    tm = (np.clip((nt - 1.7) * 1.6, 0, 0.8) * np.clip(1 - dist / 12, 0, 1) * np.clip(n3 + 0.9, 0, 1))[..., None]
    grass = np.array([0.50, 0.45, 0.33], np.float32)
    far = (np.clip(n3 + 0.4, 0, 1) * 0.05)[..., None]
    col = col * (1 - tm) + grass * tm
    col = col * (1 - far) + grass * far
    return col.astype(np.float32), n1, n2, n3, fade


def g_field(X, Z, dist):
    return _snow(X, Z, dist)[0]


def g_airfield(X, Z, dist):
    col, n1, n2, n3, fade = _snow(X, Z, dist)
    ax = np.abs(X)
    m = ax < 22
    v = 0.58 + 0.025 * n2 + 0.02 * n1 * fade
    con = np.stack([v, v * 1.01, v * 1.03], -1)
    j = ((np.mod(X, 7.5) < 0.09) | (np.mod(Z, 7.5) < 0.09))
    con = np.where(j[..., None], con * 0.8, con)
    cl = (ax < 0.22) & (np.mod(Z, 30) < 18)
    con = np.where(cl[..., None], np.array([0.86, 0.80, 0.52], np.float32), con)
    ed = (ax > 21.3) & (ax < 21.7)
    con = np.where(ed[..., None], np.array([0.88, 0.88, 0.86], np.float32), con)
    pk = (Z > 6) & (Z < 36) & (np.mod(X + 21, 3.0) < 1.5) & (ax < 20)
    con = np.where(pk[..., None], np.array([0.80, 0.80, 0.79], np.float32), con)
    sn = np.clip((n3 - 0.5) * 1.5 + (ax - 18) * 0.12, 0, 1)[..., None]
    con = con * (1 - sn) + col * sn
    return np.where(m[..., None], con, col)


def g_village(X, Z, dist):
    col, n1, n2, n3, fade = _snow(X, Z, dist)
    ax = np.abs(X)
    v = 0.74 + 0.02 * n2
    path = np.stack([v * 0.97, v * 0.98, v * 1.01], -1)
    rut = (np.abs(ax - 0.95) < 0.22)
    path = np.where(rut[..., None], path * np.array([0.82, 0.8, 0.78], np.float32), path)
    k = np.clip((2.8 - ax) / 0.6, 0, 1)[..., None]
    return col * (1 - k) + path * k


def g_road(X, Z, dist):
    col, n1, n2, n3, fade = _snow(X, Z, dist)
    az = np.abs(Z)
    v = 0.30 + 0.02 * n2 + 0.025 * n1 * fade
    asp = np.stack([v, v * 1.01, v * 1.05], -1)
    dust = np.clip((n2 - 0.7) * 0.8, 0, 0.6)[..., None]
    asp = asp * (1 - dust) + np.array([0.78, 0.8, 0.84], np.float32) * dust
    el = (az > 3.0) & (az < 3.16)
    asp = np.where(el[..., None], np.array([0.84, 0.85, 0.86], np.float32), asp)
    cl = (az < 0.07) & (np.mod(X, 6.0) < 3.0)
    asp = np.where(cl[..., None], np.array([0.84, 0.85, 0.86], np.float32), asp)
    k = np.clip((3.6 - az) / 0.25, 0, 1)[..., None]
    return col * (1 - k) + asp * k


# ---------------------------------------------------------------- sprites
_SP = {}


def sp(key, fn):
    if key not in _SP:
        _SP[key] = fn()
    return _SP[key]


def pole():
    im = Image.new('RGBA', (60, 900), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rectangle([24, 0, 36, 900], fill=(62, 52, 44, 255))
    d.rectangle([0, 60, 60, 70], fill=(62, 52, 44, 255))
    for x in (4, 54):
        d.rectangle([x - 3, 48, x + 3, 60], fill=(180, 180, 170, 255))
    return im


def survivor(shovel=True):
    """Helmet hero from the AZOVSTAL library as 'the other survivor' + drawn shovel + trousers."""
    src = Image.open(f"{WD}/assets/hero/neutral.png").convert('RGBA')
    w, h = src.size
    ext = 110
    can = Image.new('RGBA', (w + 120, h + ext + 40), (0, 0, 0, 0))
    ox, oy = 20, 40
    d = ImageDraw.Draw(can)
    a = np.asarray(src)[..., 3]
    rows = np.nonzero(a[h - 3] > 128)[0]
    x0, x1 = (rows.min(), rows.max()) if len(rows) else (w * 0.25, w * 0.75)
    # trousers
    d.polygon([(ox + x0 + 10, oy + h - 4), (ox + x1 - 10, oy + h - 4), (ox + x1 - 30, oy + h + ext), (ox + x0 + 30, oy + h + ext)], fill=(40, 42, 46, 255))
    d.line([(ox + (x0 + x1) / 2, oy + h + 10), (ox + (x0 + x1) / 2, oy + h + ext)], fill=(28, 30, 33, 255), width=4)
    d.rectangle([ox + x0 + 10, oy + h - 8, ox + x1 - 10, oy + h + 6], fill=(30, 30, 30, 255))
    if shovel:
        hx0, hy0, hx1, hy1 = ox + w * 0.74, oy + h + ext, ox + w * 0.86, oy + 70
        d.line([(hx0, hy0), (hx1, hy1)], fill=(116, 84, 52, 255), width=13)
        d.line([(hx0 + 3, hy0), (hx1 + 3, hy1)], fill=(150, 112, 72, 255), width=3)
        bx, by = hx1, hy1
        blade = [(bx - 34, by + 18), (bx + 34, by + 18), (bx + 30, by - 60), (bx, by - 92), (bx - 30, by - 60)]
        d.polygon(blade, fill=(92, 98, 104, 255))
        d.polygon([(bx - 10, by + 12), (bx + 4, by + 12), (bx + 2, by - 70), (bx - 8, by - 60)], fill=(150, 156, 162, 255))
        d.rectangle([bx - 8, by + 14, bx + 8, by + 34], fill=(70, 74, 78, 255))
    can.alpha_composite(src, (ox, oy))
    can.info['ppm'] = 376.0
    return can


def surv_bb(x, z):
    im = sp('surv', survivor)
    hm = im.height / 376.0
    top = 1.86 + 40 / 376.0  # helmet top ~1.86 m
    return dict(img=im, x=x, z=z, y0=top - hm, h=hm)


# ---------------------------------------------------------------- worlds
_W = {}


def world(name):
    if name in _W:
        return _W[name]
    r = np.random.default_rng(sum(map(ord, name)))
    if name == 'field':
        w = World(g_field, 3, 1.0, 300)
        for k in range(70):
            cx_, cz_ = r.uniform(-250, 250), r.uniform(70, 330)
            for j in range(r.integers(3, 8)):
                w.bb(sp(('pine', k % 9), lambda k=k: pine(k)), cx_ + r.normal(0, 8), cz_ + r.normal(0, 6), 0, r.uniform(9, 17))
        for k in range(14):
            w.bb(sp(('bare', k % 5), lambda k=k: bare_tree(40 + k)), r.uniform(-120, 120), r.uniform(25, 160), 0, r.uniform(7, 11))
        for z in range(-20, 420, 45):
            w.bb(sp('pole', pole), -26, z, 0, 9)
        for k in range(6):
            w.bb(sp(('hay', k % 3), lambda k=k: hay_bale(k)), r.uniform(-40, 40), r.uniform(20, 90), 0, 1.25)
        for k in range(26):
            sd = r.choice([-1, 1])
            w.bb(sp(('bare', k % 5), lambda k=k: bare_tree(40 + k)), sd * r.uniform(5, 30), r.uniform(6, 70), 0, r.uniform(2.2, 4.5))
        for k in range(10):
            sd = r.choice([-1, 1])
            w.bb(sp(('pine', k % 9), lambda k=k: pine(k)), sd * r.uniform(12, 40), r.uniform(15, 60), 0, r.uniform(6, 11))
    elif name == 'airfield':
        w = World(g_airfield, 5, 0.8, 320)
        mt = metal_tex(30, 10, 40, seed=3, base=(110, 116, 122), rust=0.6)
        mt2 = metal_tex(16, 10, 40, seed=4, base=(96, 102, 108), rust=0.9)
        rf = roof_tex(1, 20, 16, 30)
        for k, z in enumerate((90, 135, 180)):
            w.box(62, z, 30, 22, 10, mt, mt2, rot=90, roof=rf)
        w.box(-56, 150, 6, 6, 13, mt2, mt2, roof=rf)
        w.box(-56, 150, 7.5, 7.5, 3, sp('twin', lambda: house_side(7.5, 3, 9, 60, (70, 80, 90))), sp('twin', lambda: house_side(7.5, 3, 9, 60, (70, 80, 90))), y0=13, roof=rf)
        for k in range(50):
            w.bb(sp(('pine', k % 9), lambda k=k: pine(k)), r.uniform(-260, 260) * (1 if r.uniform() < .5 else 1), r.uniform(230, 400), 0, r.uniform(10, 18))
        for z in range(10, 400, 30):
            for x in (-23.5, 23.5):
                w.bb(sp('lamp', lambda: road_post()), x, z, 0, 0.6)
    elif name == 'village':
        w = World(g_village, 7, 1.0, 220)
        rf = roof_tex(2, 10, 6, 50)
        for k, z in enumerate(range(14, 160, 16)):
            for side in (-1, 1):
                if r.uniform() < 0.15: continue
                wf, dd = r.uniform(6, 8.5), r.uniform(6, 8)
                seed = k * 2 + (side > 0)
                fr = sp(('hf', seed), lambda seed=seed, wf=wf: house_front(wf, 3.0, 2.2, seed, 70, door=True))
                sd = sp(('hs', seed), lambda seed=seed, dd=dd: house_side(dd, 3.0, seed, 70))
                rot = (90 if side < 0 else -90) + r.uniform(-6, 6)
                w.box(side * (10 + r.uniform(0, 4)), z + r.uniform(-2, 2), wf, dd, 3.0, fr, sd, rot=rot, roof=rf, ridge=2.2)
                for j in range(2):
                    w.bb(sp(('pine', (k + j) % 9), lambda k=k, j=j: pine(k + j)), side * r.uniform(19, 30), z + r.uniform(-8, 8), 0, r.uniform(9, 15))
                fz = z + 8
                ft = sp(('pf', k % 4), lambda k=k: plank_tex(6, 1.6, 60, base=(70, 66, 62), seed=k))
                w.quad(ft, [(side * 6.5, 1.6, fz - 3), (side * 6.5, 1.6, fz + 3), (side * 6.5, 0, fz + 3), (side * 6.5, 0, fz - 3)], cull=False)
            if r.uniform() < 0.5:
                w.bb(sp(('bare', k % 5), lambda k=k: bare_tree(40 + k)), r.choice([-1, 1]) * r.uniform(4.5, 7), z + 4, 0, r.uniform(7, 10))
        for k in range(40):
            w.bb(sp(('pine', k % 9), lambda k=k: pine(k)), r.uniform(-200, 200), r.uniform(180, 320), 0, r.uniform(10, 17))
    elif name == 'road':
        w = World(g_road, 11, 1.0, 260)
        # dark plank fence on the player's left, between player and road
        for k in range(22):
            x1 = -1.2 - k * 2.0
            ft = sp(('rf', k % 5), lambda k=k: plank_tex(2.0, 2.1, 80, base=(44, 48, 54), seed=200 + k))
            w.quad(ft, [(x1 - 2.0, 2.1, -4.6), (x1, 2.1, -4.6), (x1, 0, -4.6), (x1 - 2.0, 0, -4.6)], cull=False)
        w.bb(sp(('bare', 1), lambda: bare_tree(41)), -4.0, -3.9, 0, 9.5)
        for x in range(-150, 151, 25):
            w.bb(sp('post', road_post), x + 9, -4.0, 0, 1.0)
            w.bb(sp('post', road_post), x + 21, 4.0, 0, 1.0)
        rft = sp('rail', lambda: rail_fence_tex(5.0))
        for x in range(-120, 120, 5):
            w.quad(rft, [(x, 1.3, 8), (x + 5, 1.3, 8), (x + 5, 0, 8), (x, 0, 8)], cull=False)
        for k in range(9):
            w.bb(sp(('hay', k % 3), lambda k=k: hay_bale(k)), r.uniform(-40, 70), r.uniform(22, 70), 0, 1.25)
        rf = roof_tex(3, 10, 6, 50)
        for k in range(8):
            seed = 50 + k
            fr = sp(('hf', seed), lambda seed=seed: house_front(7, 3.0, 2.2, seed, 60))
            sd = sp(('hs', seed), lambda seed=seed: house_side(7, 3.0, seed, 60))
            w.box(-60 - k * 13 + r.uniform(-3, 3), 55 + r.uniform(-8, 8), 7, 7, 3.0, fr, sd, rot=r.uniform(-20, 20), roof=rf, ridge=2.2)
        for k in range(60):
            w.bb(sp(('pine', k % 9), lambda k=k: pine(k)), r.uniform(-250, 250), r.uniform(110, 300), 0, r.uniform(10, 17))
        for k in range(30):  # forest behind the player / base
            w.bb(sp(('pine', k % 9), lambda k=k: pine(k)), r.uniform(-120, 160), r.uniform(-140, -60), 0, r.uniform(10, 18))
        build_base(w, 11.64, -29.25, 153.4)
        w.bb(sp(('bare', 3), lambda: bare_tree(43)), 22.0, -12.0, 0, 11)
    _W[name] = w
    return w


def build_base(w, bx, bz, rot):
    """Absurdly big self-made base (reconstruction / illustration)."""
    c, s = math.cos(math.radians(rot)), math.sin(math.radians(rot))
    def at(lx, lz):
        return bx + lx * c + lz * s, bz - lx * s + lz * c
    rf = sp('mroof', lambda: metal_tex(16, 16, 20, 9, (100, 104, 110), 0.8))
    def pw(key, wm, hm, seed, crown=True):
        def mk():
            im = patch_wall(wm, hm, seed, 40, crown)
            im.info['top'] = hm + (0.9 if crown else 0)
            return im
        return sp(key, mk)
    def wall_with_gate():
        im = patch_wall(30, 9, 1, 40, True)
        d = ImageDraw.Draw(im); top = int(0.9 * 40)
        gx0, gx1 = 12 * 40, 18 * 40; gy0 = top + 4 * 40
        d.rectangle([gx0, gy0, gx1, im.height], fill=(58, 62, 66, 255))
        for xx in range(gx0, gx1, 18):
            d.line([(xx, gy0), (xx, im.height)], fill=(80, 84, 88, 255), width=3)
        d.line([((gx0 + gx1) // 2, gy0), ((gx0 + gx1) // 2, im.height)], fill=(30, 30, 32, 255), width=6)
        im.info['top'] = 9.9
        return im
    front = sp('bwall', wall_with_gate)
    side = pw('bside', 10, 9, 2, False)
    x, z = at(0, 0)
    w.box(x, z, 30, 1.2, 9, front, side, rot=rot, roof=rf)
    for lx in (-17, 17):
        x, z = at(lx, 1.0)
        tw = pw(('btw', lx), 5, 15, 3 + (lx > 0))
        w.box(x, z, 5, 5, 15, tw, tw, rot=rot, roof=rf)
    x, z = at(0, 8)
    kp = pw('bkeep', 18, 15, 7)
    w.box(x, z, 18, 10, 15, kp, pw('bkeeps', 10, 15, 8), rot=rot, roof=rf)
    x, z = at(4, 12)
    tt = pw('btall', 5, 22, 11)
    w.box(x, z, 5, 5, 22, tt, tt, rot=rot, roof=rf)
    x, z = at(-8, 13)
    w.box(x, z, 7, 6, 19, pw('bmid', 7, 19, 13), pw('bmids', 6, 19, 14), rot=rot, roof=rf)


# ---------------------------------------------------------------- timeline
T60, T5 = 0.0, 6.2
SHOTS = [  # name, t0, t1
    ('field', 0.0, 1.40), ('air', 1.40, 2.80), ('village', 2.80, 4.80), ('look', 4.80, 6.20),
    ('road', 6.20, 16.50), ('close', 16.50, 19.30), ('base', 19.30, 27.95), ('final', 27.95, DUR)]
T_CAR = 9.0
SURV_FAR = (17.0, 40.0)
SURV_MID = (4.0, 9.6)
SURV_END = (0.13, -5.0)
CAM0 = (0.0, -6.0)


def run_bob(t, speed=1.0):
    ph = t * 2.7 * 2 * math.pi * speed
    return 0.05 * abs(math.sin(ph / 2)) - 0.025, 0.7 * math.sin(ph / 2), 0.5 * math.sin(ph / 4)


def yaw_road(t):
    """Continuous camera yaw for the road world (6.2 .. 27.95)."""
    y_far = math.degrees(math.atan2(SURV_FAR[0] - CAM0[0], SURV_FAR[1] - CAM0[1]))
    keys = [(6.2, 24.0), (8.9, 27.0), (9.35, 26.0), (10.55, -46.0), (11.1, -46.0), (12.0, y_far), (19.3, y_far)]
    if t >= 19.3:
        y_mid = math.degrees(math.atan2(SURV_MID[0], SURV_MID[1] - CAM0[1]))
        k2 = [(19.3, y_mid), (20.35, 153.4), (26.2, 153.4), (26.9, 118.0), (27.55, 2.0), (27.95, 0.0)]
        keys = k2
    for (ta, ya), (tb, yb) in zip(keys, keys[1:]):
        if ta <= t <= tb:
            return lerp(ya, yb, ease((t - ta) / (tb - ta)))
    return keys[-1][1]


def camera(t):
    name = [s for s in SHOTS if s[1] <= t < s[2]][0][0] if t < DUR else 'final'
    if name == 'field':
        by, br, bp = run_bob(t)
        return 'field', Cam(0.6 * math.sin(t), 1.7 + by, 6.0 * t, 6 + 3 * math.sin(t * 1.3) + bp, -3 + by * 8, br, 64)
    if name == 'air':
        u = t - 1.40; by, br, bp = run_bob(t)
        return 'airfield', Cam(-3.0, 1.7 + by, 6.0 * u, -1 + bp, -2.5 + by * 8, br, 64)
    if name == 'village':
        u = t - 2.80; by, br, bp = run_bob(t, 0.9)
        yaw = 0
        if u < 0.8: yaw = lerp(0, 38, ease(u / 0.8))
        elif u < 1.6: yaw = lerp(38, -34, ease((u - 0.8) / 0.8))
        else: yaw = lerp(-34, -6, ease((u - 1.6) / 0.4))
        return 'village', Cam(0.4, 1.7 + by, 4.6 * u, yaw + bp, -2 + by * 6, br, 64)
    if name == 'look':
        u = t - 4.80
        z0 = 4.6 * 2.0
        sl = max(0.0, 1 - u / 0.35)
        z = z0 + 4.6 * (u - 0.5 * u * u / 0.35) if u < 0.35 else z0 + 4.6 * 0.175
        yaw = lerp(-6, 85, ease(u / 1.1))
        pitch = lerp(-2, 34, ease((u - 0.35) / 0.8))
        return 'village', Cam(0.4, 1.7, z, yaw, pitch, 0.6 * math.sin(u * 2.0), 64)
    sway_y = 0.25 * math.sin(t * 0.9) + 0.12 * math.sin(t * 2.3)
    sway_p = 0.18 * math.sin(t * 0.7 + 1)
    if name == 'road':
        hfov = 64.0
        if t > 13.6:
            hfov = lerp(64, 17, ease((t - 13.6) / 2.6))
        pitch = -1.5 + sway_p
        if t > 12:
            pitch = lerp(-1.5, -0.5, ease((t - 12) / 2)) + sway_p * (hfov / 64)
        return 'road', Cam(CAM0[0], 1.7, CAM0[1], yaw_road(t) + sway_y * hfov / 64, pitch, 0.0, hfov)
    if name == 'close':
        u = t - 16.5
        hfov = lerp(10.5, 8.6, ease(u / 2.8))
        pitch = math.degrees(math.atan2(1.25 - 1.7, math.hypot(SURV_MID[0], SURV_MID[1] - CAM0[1])))
        y_mid = math.degrees(math.atan2(SURV_MID[0] - CAM0[0], SURV_MID[1] - CAM0[1]))
        return 'road', Cam(CAM0[0], 1.7, CAM0[1], y_mid + sway_y * 0.12, pitch + sway_p * 0.15, 0.0, hfov)
    if name == 'base':
        hfov = 64.0; pitch = lerp(-1.0, 9.0, ease((t - 19.6) / 0.8)) + sway_p
        if 20.4 <= t < 26.2:
            hfov = lerp(64, 54, ease((t - 20.4) / 5.8))
        elif t >= 26.2:
            hfov = lerp(54, 64, ease((t - 26.2) / 0.7))
            pitch = lerp(9, 28, ease((t - 26.2) / 0.7)) if t < 26.95 else lerp(28, -1.5, ease((t - 26.95) / 0.6))
        if t < 19.65:
            hfov = lerp(10.0, 64, ease((t - 19.3) / 0.35))
        return 'road', Cam(CAM0[0], 1.7, CAM0[1], yaw_road(t) + sway_y, pitch, 0.0, hfov)
    # final
    u = t - 27.95
    j = math.exp(-u * 7)
    r = np.random.default_rng(int(t * FPS))
    sh = j * 1.6
    return 'road', Cam(CAM0[0] + 0.0, 1.7 - 0.06 * j, CAM0[1] - 0.15 * j, 0.0 + r.uniform(-sh, sh) + sway_y * 0.5, 3.0 + r.uniform(-sh, sh) + 3 * j, r.uniform(-sh, sh) * 0.8, 48 + 10 * j)


def car_pos(t):
    return 14.0 - 16.0 * (t - T_CAR), 1.75


def extras(t):
    ex = []
    if 8.5 <= t <= 12.5:
        x, z = car_pos(t)
        ex.append(dict(img=sp('car', car_side), x=x, z=z, y0=0.0, h=1.55))
    tuft = sp('tuft', lambda: grass_tuft(3))
    if 11.0 <= t < 16.5:
        ex.append(surv_bb(*SURV_FAR)); ex.append(dict(img=tuft, x=SURV_FAR[0], z=SURV_FAR[1] - 0.4, y0=0.0, h=0.95))
    if 16.5 <= t < 19.65:
        ex.append(surv_bb(*SURV_MID)); ex.append(dict(img=tuft, x=SURV_MID[0] - 0.2, z=SURV_MID[1] - 0.5, y0=0.0, h=0.9))
    if t >= 27.95:
        ex.append(surv_bb(*SURV_END))
    return ex


# ---------------------------------------------------------------- mascot reactions
MASCOT = [  # t0, t1, character folder, pose, side
    (3.75, 4.65, 'hero3', 'doubt', 'r'),
    (5.0, 5.85, 'hero3', 'offended', 'r'),
    (6.55, 7.55, 'hero3', 'smug', 'r'),
    (10.45, 11.15, 'hero2', 'surprise', 'r'),
    (17.35, 18.95, 'hero3', 'skeptic', 'r'),
    (24.85, 25.55, 'hero3', 'confused', 'r'),
    (25.55, 26.2, 'hero3', 'facepalm', 'r'),
    (28.35, DUR + 1, 'hero3', 'scared', 'l'),
]
_MC = {}


def mascot_img(folder, pose, hpx=800):
    key = (folder, pose, hpx)
    if key not in _MC:
        im = Image.open(f"{WD}/assets/{folder}/{pose}.png").convert('RGBA')
        bb = im.getbbox(); im = im.crop(bb)
        s = hpx / im.height
        im = im.resize((int(im.width * s), hpx), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.2, 40, 2))
        a = np.asarray(im, np.float32) / 255
        al = a[..., 3]
        rim = np.clip(al - np.roll(al, -6, 1), 0, 1)
        a[..., :3] = np.clip(a[..., :3] + rim[..., None] * REDF * 0.5, 0, 1)
        _MC[key] = Image.fromarray((a * 255).astype(np.uint8), 'RGBA')
    return _MC[key]


def mascots(f, t):
    for t0, t1, fo, pose, side in MASCOT:
        if not (t0 <= t < t1):
            continue
        u = t - t0
        big = pose in ('confused', 'facepalm')
        im = mascot_img(fo, pose, 760 if pose == 'scared' else (880 if big else 780))
        pop = eo(u / 0.18)
        cont = (t0 == 25.55)
        if cont:
            pop = 1.0
        sc = 1 + (0.16 * math.exp(-u * 9) * math.cos(u * 26) if not cont else 0.05 * math.exp(-u * 12))
        out = ease((u - (t1 - t0 - 0.14)) / 0.14) if t1 < DUR else 0
        if t0 == 24.85: out = 0
        cx = 745 if side == 'r' else 250
        cy = H + 40 - im.height / 2 * sc + (1 - pop) * 700 + out * 900
        if pose == 'scared':
            r = np.random.default_rng(int(t * FPS) + 7)
            cx += r.uniform(-11, 11); cy += r.uniform(-8, 8)
        f = over(f, im, cx, cy, 1.0, scale=sc, shadow=0.55)
    return f


# ---------------------------------------------------------------- overlays
def online_line(n, size=96):
    key = ('ol', n, size)
    if key not in _SP:
        parts = [('ОНЛАЙН — ', WHITE), (str(n), RED), (' ГРАВЦІВ', WHITE)]
        ims = [text_img(p, 'oswald', size, 'Bold', 3, c, pad=20) for p, c in parts]
        Wt = sum(i.width for i in ims) - 40 * (len(ims) - 1)
        can = Image.new('RGBA', (Wt, max(i.height for i in ims)), (0, 0, 0, 0))
        x = 0
        for i in ims:
            can.alpha_composite(i, (x, 0)); x += i.width - 40
        _SP[key] = can
    return _SP[key]


def header(f, t):
    f = over(f, text_img('POV:', 'inter', 46, 'Bold', 2, WHITE), 540, 238, 1.0, shadow=0.8)
    n = 60 if t < T5 else 5
    sc = 1.0
    if T5 <= t < T5 + 0.35:
        u = (t - T5) / 0.35
        sc = 1 + 0.1 * (1 - eo(u))
    f = over(f, online_line(n), 540, 322, 1.0, scale=sc, shadow=0.85)
    def pill():
        tx = text_img('РЕКОНСТРУКЦІЯ · НЕ ІГРОВИЙ ЗАПИС', 'inter', 20, 'SemiBold', 3, WHITE, pad=14)
        can = Image.new('RGBA', (tx.width + 20, tx.height), (0, 0, 0, 0))
        ImageDraw.Draw(can).rounded_rectangle([0, 8, can.width - 1, can.height - 8], 16, fill=(16, 18, 22, 120))
        can.alpha_composite(tx, (10, 0)); return can
    f = over(f, sp('pill', pill), 540, 400, 0.9)
    return f


def logo(f, t):
    def mk():
        mono = logo_frame(110)
        t1 = text_img('AZOVSTAL', 'oswald', 46, 'Bold', 3, WHITE, pad=10)
        t2 = text_img('DAYZ', 'oswald', 46, 'Bold', 3, RED, pad=10)
        can = Image.new('RGBA', (mono.width + 14 + max(t1.width, t2.width), max(mono.height, t1.height + t2.height - 16)), (0, 0, 0, 0))
        can.alpha_composite(mono, (0, (can.height - mono.height) // 2))
        can.alpha_composite(t1, (mono.width + 14, can.height // 2 - t1.height + 8))
        can.alpha_composite(t2, (mono.width + 14, can.height // 2 - 8))
        return can
    im = sp('logo_wm', mk)
    a = 0.95 * (1 - ease((t - 28.3) / 0.12))
    return over(f, im, 50 + im.width / 2, 1460, a, shadow=0.7)


def seriously(f, t):
    t0, t1 = 17.65, 19.25
    if t0 <= t < t1:
        u = t - t0
        a = eo(u / 0.12) * (1 - ease((u - (t1 - t0 - 0.12)) / 0.12))
        sc = 1 + 0.3 * math.exp(-u * 10)
        f = over(f, text_img('СЕРЙОЗНО?', 'oswald', 150, 'Bold', 6, WHITE), 540, 560, a, scale=sc, shadow=0.9)
    return f


# ---------------------------------------------------------------- post
_POST = {}


def post_bank(RW, RH):
    if (RW, RH) not in _POST:
        yy, xx = np.mgrid[0:RH, 0:RW].astype(np.float32)
        d = np.sqrt(((xx - RW / 2) / (RW * 0.62)) ** 2 + ((yy - RH / 2) / (RH * 0.62)) ** 2)
        vig = np.clip(1 - 0.55 * np.clip(d - 0.45, 0, 1) ** 1.6, 0, 1)[..., None]
        r = np.random.default_rng(3)
        gr = [r.standard_normal((RH // 2, RW // 2)).astype(np.float32).repeat(2, 0).repeat(2, 1)[:RH, :RW] for _ in range(6)]
        fl = r.uniform(0, 1, (420, 4)).astype(np.float32)
        _POST[(RW, RH)] = (vig, gr, fl)
    return _POST[(RW, RH)]


def snowfall(img, cam, t, RW, RH):
    _, _, fl = post_bank(RW, RH)
    lay = Image.new('L', (RW, RH), 0); d = ImageDraw.Draw(lay)
    fpd = RW / cam.hfov
    for x0, y0, z, ph in fl:
        sz = (0.6 + 2.6 * z) * RW / 1080
        x = (x0 * RW * 1.5 - cam.yaw * fpd * (0.3 + z) + 18 * math.sin(t * 0.8 + ph * 6) * z + t * 25 * z) % (RW * 1.5) - RW * 0.25
        y = (y0 * RH + t * (60 + 170 * z) * RH / 1920 + cam.pitch * fpd * (0.3 + z)) % RH
        d.ellipse([x - sz, y - sz, x + sz, y + sz], fill=int(150 + 100 * z))
    lay = lay.filter(ImageFilter.GaussianBlur(0.8 * RW / 1080))
    a = np.asarray(lay, np.float32)[..., None] / 255 * 0.8
    return img * (1 - a) + np.array([0.96, 0.97, 1.0], np.float32) * a


def frame_rgb(t, Q=1.0, out_wh=(W, H)):
    RW, RH = int(W * Q), int(H * Q)
    wname, cam = camera(t)
    wd = world(wname)
    img = wd.render(cam, RW, RH, t, extras(t))
    # motion blur from yaw speed
    _, c2 = camera(min(DUR - 1e-3, t + 1 / 60)); _, c1 = camera(max(0, t - 1 / 60))
    dy = (c2.yaw - c1.yaw) / 2 * (RW / cam.hfov)
    if abs(dy) > 2.5:
        n = int(min(24, abs(dy))); acc = np.zeros_like(img)
        for k in range(n):
            acc += np.roll(img, int((k - n / 2) * np.sign(dy)), 1)
        img = acc / n
    dp = (c2.pitch - c1.pitch) / 2 * (RW / cam.hfov)
    if abs(dp) > 2.5:
        n = int(min(20, abs(dp))); acc = np.zeros_like(img)
        for k in range(n):
            acc += np.roll(img, int((k - n / 2) * np.sign(dp)), 0)
        img = acc / n
    if wname in ('field', 'village', 'road', 'airfield'):
        img = snowfall(img, cam, t, RW, RH)
    vig, gr, _ = post_bank(RW, RH)
    img = np.clip(img, 0, 1)
    img = (img - 0.5) * 1.08 + 0.5
    img = img * np.array([0.98, 1.0, 1.03], np.float32)
    img = img * vig + DARK * (1 - vig) * 0.5
    im = Image.fromarray((np.clip(img, 0, 1) * 255).astype(np.uint8))
    if abs(cam.roll) > 0.05:
        im = im.rotate(cam.roll, Image.BILINEAR, expand=False).resize((int(RW * 1.03), int(RH * 1.03)), Image.BILINEAR)
        im = im.crop(((im.width - RW) // 2, (im.height - RH) // 2, (im.width - RW) // 2 + RW, (im.height - RH) // 2 + RH))
    if Q != 1.0:
        im = im.resize((W, H), Image.BILINEAR)
    f = np.asarray(im, np.float32) / 255
    f = f.copy()
    # whiteout beat before the cut to 5 players
    if 5.88 <= t < T5:
        k = ease((t - 5.88) / 0.22)
        f = f * (1 - k) + np.array([0.95, 0.96, 0.98], np.float32) * k
    # hard flash at the final jolt
    if 27.95 <= t < 28.05:
        f = f * 0.5 + 0.5
    f = mascots(f, t)
    f = seriously(f, t)
    f = header(f, t)
    f = logo(f, t)
    f = f + gr[int(t * FPS) % len(gr)][..., None][:1, :1] * 0  # keep grain bank warm
    g = post_bank(W, H)[1][int(t * FPS) % 6][..., None]
    f = f + g * 0.014
    out = (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)
    if out_wh != (W, H):
        out = np.asarray(Image.fromarray(out).resize(out_wh, Image.LANCZOS))
    return out


MODE = {'Q': 1.0, 'wh': (W, H)}


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/{MODE['tag']}_{k:02d}.mp4"
    wv, hv = MODE['wh']
    p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{wv}x{hv}', '-r', str(FPS), '-i', '-',
                          '-c:v', 'libx264', '-preset', 'medium', '-crf', '14', '-pix_fmt', 'yuv420p', out], stdin=subprocess.PIPE)
    t0 = time.time()
    for i in range(i0, i1):
        p.stdin.write(frame_rgb(i / FPS, MODE['Q'], MODE['wh']).tobytes())
        if (i - i0) % 60 == 0:
            print(f"[{k}] {i - i0}/{i1 - i0} {time.time() - t0:.0f}s", flush=True)
    p.stdin.close(); p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts); t0 = time.time()
            Image.fromarray(frame_rgb(tt)).save(f"{OUT}/still_{tt:05.2f}.jpg", quality=88)
            print('saved', tt, f"{time.time() - t0:.1f}s", flush=True)
    else:
        from multiprocessing import Pool
        if sys.argv[1] == 'preview':
            MODE.update(Q=0.5, wh=(540, 960), tag='prev')
        else:
            MODE.update(Q=1.0, wh=(W, H), tag='full')
        NF = int(round(DUR * FPS))
        nw = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        nch = nw * 3
        bounds = [(k, NF * k // nch, NF * (k + 1) // nch) for k in range(nch)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{OUT}/{MODE['tag']}_list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done')
