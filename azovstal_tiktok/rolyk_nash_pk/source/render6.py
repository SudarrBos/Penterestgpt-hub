import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import *
from scenes import *
import render4 as R4
from render3 import text_img, over, logo_frame, appear, get, _C
from timeline6 import *

WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out6"
R4.CHUNKS = CHUNKS
R4.HOT = HOT

SCHED = [('desk', 0.0, T_DEV), ('dev', T_DEV, T_LOAD), ('load', T_LOAD, T_RESOLVE), ('resolve', T_RESOLVE, T_UI),
         ('ui', T_UI, T_WINTER), ('winter', T_WINTER, 27.9), ('people', 27.9, T_BACK), ('back', T_BACK, DUR + 0.1)]
HITS = [T_DEV, T_LOAD, T_BOOM, T_RESOLVE, T_UI, T_WINTER, 27.9, T_BACK, T_TITLE]
GEN = {'winter', 'people'}
CAP_Y = 1180


def rr(d, box, r, **k):
    d.rounded_rectangle(box, r, **k)


# ------------------------------------------------------------------ smoke
class Smoke:
    def __init__(self, seed, x, y, rate=10, rise=(70, 140), spread=40, r0=18, grow=60, life=3.0, dark=0.0):
        self.r = np.random.default_rng(seed)
        n = 400
        self.ts = np.cumsum(self.r.uniform(0.5, 1.5, n) / rate)
        self.vx = self.r.uniform(-spread, spread, n)
        self.vy = -self.r.uniform(*rise, n)
        self.ph = self.r.uniform(0, 6.28, n)
        self.x, self.y, self.r0, self.grow, self.life, self.dark = x, y, r0, grow, life, dark

    def draw(self, f, t, t0, t1=1e9, amt=1.0, col=None):
        """add smoke particles emitted between t0 and min(t,t1)"""
        sc = 4
        h, w = H // sc, W // sc
        buf = np.zeros((h, w), np.float32)
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
        for k in range(len(self.ts)):
            te = t0 + self.ts[k]
            if te > t or te > t1:
                break
            age = t - te
            if age > self.life:
                continue
            u = age / self.life
            px = self.x + self.vx[k] * age + 25 * math.sin(self.ph[k] + age * 1.7)
            py = self.y + self.vy[k] * age
            rad = self.r0 + self.grow * age
            a = (1 - u) ** 1.5 * min(1, age / 0.25)
            cx, cy, rs = px / sc, py / sc, rad / sc
            x0, x1 = int(max(0, cx - 3 * rs)), int(min(w, cx + 3 * rs + 1))
            y0, y1 = int(max(0, cy - 3 * rs)), int(min(h, cy + 3 * rs + 1))
            if x1 <= x0 or y1 <= y0:
                continue
            buf[y0:y1, x0:x1] += a * np.exp(-(((xx[y0:y1, x0:x1] - cx) ** 2 + (yy[y0:y1, x0:x1] - cy) ** 2) / (rs * rs)))
        if 'smk_noise' not in _C:
            _C['smk_noise'] = vnoise(w, h * 2, 18, 4, 31)
        nz = _C['smk_noise']
        off = int(t * 22) % h
        buf = buf * (0.25 + 1.3 * nz[off:off + h] ** 1.6)
        buf = np.clip(buf * 0.5 * amt, 0, 0.8)
        m = np.asarray(Image.fromarray(buf, 'F').resize((W, H), Image.BILINEAR), np.float32)[..., None]
        c = hexf('#7d848c') if col is None else col
        c = c * (1 - self.dark) + hexf('#1a1b1f') * self.dark
        return f * (1 - m) + c * m


# ------------------------------------------------------------------ room / monitor / tower
def room_bg(t, warm=0.0):
    if 'room' not in _C:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        base = GRAPHITE * 1.15 + 0.05 * np.exp(-(((xx - 420) / 700) ** 2 + ((yy - 620) / 600) ** 2))[..., None] * hexf('#5a6a80')
        base *= (0.92 + 0.16 * vnoise(W, H, 260, 3, 5))[..., None]
        # desk
        desk = (yy > 1000).astype(np.float32)[..., None]
        base = base * (1 - desk) + desk * (hexf('#141518') * (1 - 0.3 * smoothstep(1000, 1300, yy))[..., None])
        base[1000:1004] = STEEL * 0.25
        # window with snow (upper right) behind tower
        _C['room'] = base.astype(np.float32)
    f = _C['room'].copy()
    return f


def monitor(f, scr, x0, y0, w, h, glow=0.12):
    im = scr.resize((w, h), Image.BILINEAR)
    a = np.asarray(im, np.float32) / 255
    # glow onto wall
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    gl = np.exp(-(((xx - (x0 + w / 2)) / (w * 0.8)) ** 2 + ((yy - (y0 + h / 2)) / (h * 1.1)) ** 2)) * glow
    gl = np.asarray(Image.fromarray(gl, 'F').resize((W, H), Image.BILINEAR), np.float32)
    f = f + gl[..., None] * a.reshape(-1, 3).mean(0)
    f[y0 - 12:y0 + h + 12, x0 - 12:x0 + w + 12] = hexf('#08090b')
    f[y0 - 12:y0 - 10, x0 - 12:x0 + w + 12] = STEEL * 0.3
    f[y0:y0 + h, x0:x0 + w] = a
    cx = x0 + w // 2
    f[y0 + h + 12:1000, cx - 18:cx + 18] = hexf('#0c0d10')
    f[992:1000, cx - 120:cx + 120] = hexf('#101115')
    return f


def fan(d, cx, cy, r, ang, heat):
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=(int(120 + 120 * heat), int(30 + 20 * (1 - heat)), 40), width=4)
    d.ellipse([cx - r + 8, cy - r + 8, cx + r - 8, cy + r - 8], fill=(14, 15, 18))
    for k in range(7):
        a0 = ang + k * 2 * math.pi / 7
        pts = [(cx + 12 * math.cos(a0), cy + 12 * math.sin(a0)),
               (cx + (r - 12) * math.cos(a0 + 0.25), cy + (r - 12) * math.sin(a0 + 0.25)),
               (cx + (r - 12) * math.cos(a0 + 0.75), cy + (r - 12) * math.sin(a0 + 0.75))]
        d.polygon(pts, fill=(48, 50, 56))
    d.ellipse([cx - 14, cy - 14, cx + 14, cy + 14], fill=(30, 31, 36))


def tower_img(t, w, h, heat=0.0, rpm=1.0, dead=False):
    im = Image.new('RGBA', (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    rr(d, [0, 0, w - 1, h - 1], 18, fill=(18, 19, 23, 255), outline=(70, 74, 82, 255), width=3)
    rr(d, [16, 16, w - 17, h - 17], 12, fill=(10, 11, 14, 255), outline=(40, 42, 48, 255), width=2)
    r = int(w * 0.22)
    ang = t * 22 * rpm if not dead else 0.0
    for k in range(3):
        cy = int(h * 0.2 + k * h * 0.27)
        fan(d, int(w * 0.35), cy, r, ang + k, heat)
    # GPU block
    rr(d, [int(w * 0.62), int(h * 0.42), w - 30, int(h * 0.52)], 6, fill=(36, 38, 44, 255))
    # LEDs
    col = (int(60 + 195 * heat), int(170 * (1 - heat) + 20), int(80 * (1 - heat) + 40), 255)
    if dead:
        col = (40, 40, 44, 255)
    d.rectangle([int(w * 0.62), int(h * 0.12), int(w * 0.62) + 10, int(h * 0.36)], fill=col)
    # temperature readout on case
    if not dead:
        temp = int(45 + 60 * heat)
        d.text((int(w * 0.66), int(h * 0.6)), f'{temp}°', font=font('oswald', int(w * 0.17), 'Bold'), fill=col)
    im = im.filter(ImageFilter.SMOOTH)
    return im


def paste_rgba(f, im, x0, y0, op=1.0):
    a = np.asarray(im, np.float32) / 255
    h, w = a.shape[:2]
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(W, x0 + w), min(H, y0 + h)
    sub = a[ya - y0:yb - y0, xa - x0:xb - x0]
    al = sub[..., 3:4] * op
    f[ya:yb, xa:xb] = f[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
    return f


def heat_glow(f, cx, cy, r, amt):
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    g = np.exp(-(((xx - cx) / r) ** 2 + ((yy - cy) / (r * 1.3)) ** 2)) * amt
    g = np.asarray(Image.fromarray(g, 'F').resize((W, H), Image.BILINEAR), np.float32)
    return f + g[..., None] * (CRIMSON * 0.8 + np.array([0.25, 0.08, 0.0]) * 0.4)


# ------------------------------------------------------------------ screen contents
def screen_loading(t, lt, frozen=False, healthy=False):
    sw, sh = 940, 529
    im = Image.new('RGB', (sw, sh), (10, 11, 13))
    d = ImageDraw.Draw(im)
    lg = logo_frame(120)
    im.paste(lg, (sw // 2 - lg.width // 2, 110), lg)
    if healthy:
        p = min(1.0, 0.55 + lt * 0.25)
        lbl = 'ЗБІРКА ПРОЄКТУ' if p < 1 else 'ЗБІРКА ЗАВЕРШЕНА'
    else:
        p = min(0.87, lt * 0.5)
        lbl = 'ЗАВАНТАЖЕННЯ'
    d.text((sw // 2, 330), lbl, font=font('inter', 26, 'SemiBold'), fill=(170, 176, 182), anchor='mm')
    d.rectangle([220, 372, 720, 382], fill=(32, 34, 40))
    d.rectangle([220, 372, 220 + int(500 * p), 382], fill=CRIMSON_T if not (healthy and p >= 1) else (90, 200, 120))
    d.text((sw // 2, 412), f'{int(p * 100)}%', font=font('inter', 24, 'Medium'), fill=(140, 146, 152), anchor='mm')
    if healthy and p >= 1:
        d.line([(sw // 2 + 60, 410), (sw // 2 + 70, 420), (sw // 2 + 90, 398)], fill=(90, 200, 120), width=5)
    if frozen:
        a = np.asarray(im, np.float32)
        a = a * 0.55 + 255 * 0.45 * min(1, (lt - (T_FREEZE)) / 0.4 if lt > T_FREEZE else 0)
        im = Image.fromarray(a.clip(0, 255).astype(np.uint8))
        d = ImageDraw.Draw(im)
        if lt > T_FREEZE + 0.2:
            rr(d, [170, 150, 770, 380], 10, fill=(236, 237, 240), outline=(150, 150, 155), width=2)
            d.rectangle([170, 150, 770, 196], fill=(210, 212, 216))
            d.text((190, 173), 'Програма не відповідає', font=font('inter', 24, 'SemiBold'), fill=(30, 30, 34), anchor='lm')
            d.text((198, 236), 'Зачекайте, поки програма відповість,', font=font('inter', 22, 'Regular'), fill=(40, 40, 44))
            d.text((198, 266), 'або... купіть нове залізо.', font=font('inter', 22, 'Regular'), fill=(40, 40, 44))
            for k, b in enumerate(['Чекати', 'Закрити']):
                rr(d, [520 + k * 125, 320, 635 + k * 125, 362], 6, fill=(250, 250, 252), outline=(160, 160, 166), width=2)
                d.text((577 + k * 125, 341), b, font=font('inter', 20, 'Medium'), fill=(30, 30, 34), anchor='mm')
            # spinner cursor
            ang = lt * 8
            cx, cy = 470, 300
            for k in range(8):
                a0 = ang + k * math.pi / 4
                c = int(60 + 25 * k)
                d.ellipse([cx + 14 * math.cos(a0) - 4, cy + 14 * math.sin(a0) - 4, cx + 14 * math.cos(a0) + 4, cy + 14 * math.sin(a0) + 4], fill=(c, c, c))
    return im


ERRS = [(0.25, 'ПОМИЛКА', 'Недостатньо оперативної пам’яті', 140, 280),
        (1.2, 'ПЕРЕГРІВ', 'Температура CPU: 98°C', 470, 420),
        (2.2, 'РЕНДЕР ЗУПИНЕНО', 'Відеопам’ять заповнена', 120, 610),
        (2.9, 'ПОМИЛКА', 'Тест не завершено', 430, 790),
        (3.4, 'УВАГА', 'Програма не відповідає', 200, 520),
        (3.8, 'ПЕРЕГРІВ', 'Температура CPU: 104°C', 480, 300)]
_EI = {}


def err_win(k):
    if k not in _EI:
        _, ti, tx, _, _ = ERRS[k]
        w, h = 520, 170
        im = Image.new('RGBA', (w + 30, h + 30), (0, 0, 0, 0))
        sh = Image.new('L', im.size, 0)
        ImageDraw.Draw(sh).rounded_rectangle([15, 21, w + 15, h + 21], 12, fill=170)
        im.putalpha(sh.filter(ImageFilter.GaussianBlur(10)))
        im = Image.composite(Image.new('RGBA', im.size, (0, 0, 0, 170)), Image.new('RGBA', im.size, (0, 0, 0, 0)), im.split()[3])
        d = ImageDraw.Draw(im)
        rr(d, [15, 15, w + 15, h + 15], 12, fill=(236, 237, 240, 255), outline=(120, 120, 126, 255), width=2)
        d.rounded_rectangle([15, 15, w + 15, 62], 12, fill=CRIMSON_T + (255,))
        d.rectangle([15, 45, w + 15, 62], fill=CRIMSON_T + (255,))
        d.text((38, 39), ti, font=font('inter', 24, 'Bold'), fill=(255, 255, 255, 255), anchor='lm')
        d.line([(w - 20, 31), (w - 4, 47)], fill=(255, 255, 255, 255), width=3)
        d.line([(w - 20, 47), (w - 4, 31)], fill=(255, 255, 255, 255), width=3)
        d.ellipse([40, 88, 84, 132], fill=CRIMSON_T + (255,))
        d.text((62, 110), '!', font=font('inter', 30, 'Bold'), fill=(255, 255, 255, 255), anchor='mm')
        d.text((104, 110), tx, font=font('inter', 25, 'SemiBold'), fill=(28, 28, 32, 255), anchor='lm')
        _EI[k] = im
    return _EI[k]


# ------------------------------------------------------------------ scenes
def desk_scene(t, lt, healthy=False):
    f = room_bg(t)
    heat = 0.25 + 0.5 * ss(0.5, 5.0, lt) if not healthy else 0.15
    scr = screen_loading(t, lt, frozen=not healthy, healthy=healthy)
    f = monitor(f, scr, 60, 470, 600, 338)
    tw = tower_img(t, 280, 560, heat=heat, rpm=2.0 if not healthy else 1.0)
    jit = (int(2 * math.sin(t * 90)), 0) if (not healthy and lt > 2.5) else (0, 0)
    f = heat_glow(f, 860, 700, 220, 0.12 * heat)
    f = paste_rgba(f, tw, 720 + jit[0], 440)
    if not healthy and 'smk_desk' not in _C:
        _C['smk_desk'] = Smoke(3, 860, 450, rate=12, rise=(60, 130), spread=40, r0=10, grow=34, life=2.8)
    if not healthy:
        f = _C['smk_desk'].draw(f, t, 2.4, amt=0.9)
    return f


def dev_scene(t, lt):
    f = get('dev').render(t, 'code', lt + 0.2)
    return f


def smokes():
    if 'smk_load' not in _C:
        _C['smk_load'] = Smoke(5, 540, 260, rate=22, rise=(90, 180), spread=80, r0=14, grow=52, life=3.0)
        _C['smk_boom'] = Smoke(9, 540, 560, rate=140, rise=(120, 420), spread=420, r0=26, grow=130, life=2.4, dark=0.4)


def load_scene(t, lt):
    f = room_bg(t) * 0.75
    heat = min(1.0, 0.5 + lt / 5.0)
    boom = t >= T_BOOM
    if boom:
        heat = 1.0
    tw = tower_img(t, 420, 820, heat=heat, rpm=3.0 if not boom else 0.0, dead=boom and t > T_BOOM + 0.15)
    shake = 3 * heat * math.sin(t * 77) if not boom else 0
    f = heat_glow(f, 540, 650, 360, 0.25 * heat * (1 + 0.2 * math.sin(t * 13)))
    f = paste_rgba(f, tw, int(330 + shake), 230)
    smokes()
    f = _C['smk_load'].draw(f, t, T_LOAD + 0.6, amt=0.6 + 0.6 * heat)
    if boom:
        f = _C['smk_boom'].draw(f, t, T_BOOM, T_BOOM + 0.6, amt=1.1)
    # error popups
    for k, (ta, *_r, x, y) in enumerate(ERRS):
        te = T_LOAD + ta
        if te <= t < T_BOOM + 0.05:
            p = ease_out((t - te) / 0.15)
            f = over(f, err_win(k), x + 275, y + 100, p, scale=0.8 + 0.2 * p)
    return f


def boom_fx(f, t):
    if not (T_BOOM <= t < T_BOOM + 1.6):
        return f
    lt = t - T_BOOM
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    rr_ = np.sqrt((xx - 540) ** 2 + (yy - 640) ** 2)
    ring = np.exp(-((rr_ - (60 + 1600 * lt)) / 40) ** 2) * max(0, 1 - lt / 0.9)
    core = np.exp(-(rr_ / (120 + 300 * lt)) ** 2) * math.exp(-lt * 5)
    g = np.asarray(Image.fromarray((ring * 0.7 + core * 1.6).astype(np.float32), 'F').resize((W, H), Image.BILINEAR), np.float32)
    f = f + g[..., None] * np.array([1.0, 0.55, 0.25]) * 0.9
    f = f + math.exp(-lt * 14) * 0.8
    # sparks
    r = np.random.default_rng(77)
    im = Image.new('L', (W, H), 0)
    d = ImageDraw.Draw(im)
    for k in range(90):
        ang = r.uniform(0, 2 * math.pi); sp = r.uniform(400, 1500)
        x = 540 + math.cos(ang) * sp * lt; y = 640 + math.sin(ang) * sp * lt + 600 * lt * lt
        x2 = x - math.cos(ang) * sp * 0.03; y2 = y - math.sin(ang) * sp * 0.03
        v = int(255 * max(0, 1 - lt / r.uniform(0.5, 1.2)))
        if v > 0:
            d.line([(x2, y2), (x, y)], fill=v, width=3)
    s = np.asarray(im, np.float32)[..., None] / 255
    return f + s * np.array([1.0, 0.7, 0.3])


def resolve_scene(t, lt):
    f = room_bg(t) * 0.55
    smokes()
    f = _C['smk_boom'].draw(f, t, T_BOOM, T_BOOM + 0.6, amt=1.1 * (1 - ss(0, 1.5, lt)))
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    g = np.exp(-(((xx - 540) / 520.0) ** 2 + ((yy - 600) / 520.0) ** 2)) * ss(0, 1.0, lt)
    g = np.asarray(Image.fromarray(g.astype(np.float32), 'F').resize((W, H), Image.BILINEAR), np.float32)
    return f + g[..., None] * STEEL * 0.10


def ui_scene(t, lt):
    kind = 'intro' if t < 21.9 else 'menu'
    l2 = lt if kind == 'intro' else t - 21.9
    return R4.mock_frame(t, kind, l2)


def render_scene(name, t, lt):
    if name == 'desk':
        return desk_scene(t, lt)
    if name == 'dev':
        return dev_scene(t, lt)
    if name == 'load':
        return load_scene(t, lt)
    if name == 'resolve':
        return resolve_scene(t, lt)
    if name == 'ui':
        return ui_scene(t, lt)
    if name == 'winter':
        sc = get('march'); sc.helmet = True
        return grade(sc.render(lt, walk=True, pan=-30, fig_x0=200, fig_speed=95, fig_h=420, fig_y=1560), sat=0.55, contrast=0.2, exposure=0.95)
    if name == 'people':
        return grade(get('fire').render(lt + 1), sat=0.95, contrast=0.22, exposure=1.0, sh=(-0.005, 0.0, 0.02), hi=(0.02, 0.005, -0.01))
    if name == 'back':
        return desk_scene(t, lt, healthy=True) * (1 - 0.6 * ss(T_TITLE - 0.1, T_TITLE + 0.3, t))


# ------------------------------------------------------------------ hero
HERO_SC = 1.62
HERO_X = 760
_HH = {}


def hero_img(pose):
    if pose not in _HH:
        im = Image.open(f"{WD}/assets/hero2/{pose}.png").convert('RGBA')
        w, h = int(im.width * HERO_SC), int(im.height * HERO_SC)
        im = im.resize((w, h), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.4, 50, 2))
        a = np.asarray(im, np.float32) / 255
        al = a[..., 3]
        rgb = a[..., :3] * 0.95
        sh_l = al - np.roll(np.roll(al, 4, 1), 3, 0)
        sh_r = al - np.roll(al, -5, 1)
        rgb = rgb + np.clip(sh_l, 0, 1)[..., None] * STEEL * 0.18 + np.clip(sh_r, 0, 1)[..., None] * CRIMSON * 0.25
        a[..., :3] = np.clip(rgb, 0, 1)
        ys, xs = np.nonzero(al[:int(130 * HERO_SC)] > 0.5)
        _HH[pose] = (a, xs.mean(), gaussian_filter(al, 18))
    return _HH[pose]


def voice_env6():
    from scipy.io import wavfile
    n = int(DUR * FPS) + 2
    e = np.zeros(n)
    for c, at in VOICE:
        sr, x = wavfile.read(f"{WD}/tts6/{c}.wav")
        x = x.astype(np.float32)
        if x.ndim > 1:
            x = x.mean(1)
        if np.abs(x).max() > 2:
            x /= 32768.0
        hop = sr // FPS
        for k in range(len(x) // hop):
            j = int(round(at * FPS)) + k
            if j < n:
                e[j] = max(e[j], np.sqrt((x[k * hop:(k + 1) * hop] ** 2).mean()))
    e = gaussian_filter(e / (e.max() + 1e-6), 0.8)
    return np.clip(e * 1.6, 0, 1)


VENV = voice_env6()


def hero(f, t, i):
    pose = [p for ts, p in POSES if t >= ts][-1]
    t0 = [ts for ts, p in POSES if t >= ts][-1]
    a, headx, sm = hero_img(pose)
    ve = VENV[min(i, len(VENV) - 1)]
    enter = ease_out((t - 0.05) / 0.45)
    pop = math.exp(-(t - t0) * 11) * 0.06 if t0 > 0 else 0.0
    shake = 0
    if pose == 'scream':
        shake = 4 * math.sin(t * 70)
    breath = 5 * math.sin(2 * math.pi * 0.28 * t)
    scale = 1 + pop + 0.012 * ve
    h, w = a.shape[:2]
    if abs(scale - 1) > 0.002:
        im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA').resize((int(w * scale), int(h * scale)), Image.BILINEAR)
        a2 = np.asarray(im, np.float32) / 255
        sm2 = np.asarray(Image.fromarray(sm.astype(np.float32), 'F').resize((im.width, im.height), Image.BILINEAR), np.float32)
    else:
        a2, sm2 = a, sm
    h2, w2 = a2.shape[:2]
    x0 = int(HERO_X - headx * scale + shake)
    y0 = int(H + 25 - h2 + breath - 10 * ve + 650 * (1 - enter))
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(W, x0 + w2), min(H, y0 + h2)
    if xb <= xa or yb <= ya:
        return f
    sub = a2[ya - y0:yb - y0, xa - x0:xb - x0]
    shd = sm2[ya - y0:yb - y0, xa - x0:xb - x0, None]
    f[ya:yb, xa:xb] *= 1 - 0.55 * np.clip(shd * 1.4, 0, 1)
    al = sub[..., 3:4]
    f[ya:yb, xa:xb] = f[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
    return f


# ------------------------------------------------------------------ typography
def glitch_title(f, txt, size, col, cx, cy, t, t0, t1=None, tracking=6, var='Bold', shadow=0.7, smoke_key=None):
    if t < t0 or (t1 is not None and t >= t1):
        return f
    lt = t - t0
    a = ease_out(lt / 0.15) * (1 if t1 is None else 1 - ss(t1 - 0.2, t1, t))
    k = math.exp(-lt * 9)
    sc = 1 + 0.35 * k
    if k > 0.05:
        f = over(f, text_img(txt, 'oswald', size, var, tracking, (255, 40, 60)), cx - 16 * k, cy, a * 0.7 * k, scale=sc, add=True)
        f = over(f, text_img(txt, 'oswald', size, var, tracking, (40, 160, 255)), cx + 16 * k, cy, a * 0.7 * k, scale=sc, add=True)
    jx = 10 * k * math.sin(lt * 90)
    return over(f, text_img(txt, 'oswald', size, var, tracking, col), cx + jx, cy, a, scale=sc, shadow=shadow)


def strike(f, cx, cy, w, t, t0, th=10):
    p = ease_out((t - t0) / 0.25)
    if p <= 0:
        return f
    x0 = int(cx - w / 2); x1 = int(x0 + w * p)
    f[int(cy - th / 2):int(cy + th / 2), x0:x1] = CRIMSON
    return f


def chip(f, txt, cx, cy, t, t0):
    a = ease_out((t - t0) / 0.2)
    if a <= 0:
        return f
    fn = font('oswald', 40, 'SemiBold')
    w = int(text_width(txt, fn, 2)) + 96
    h = 70
    im = Image.new('RGBA', (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    rr(d, [0, 0, w - 1, h - 1], 35, fill=(16, 17, 20, 230), outline=CRIMSON_T + (255,), width=3)
    d.line([(24, 36), (34, 46), (52, 24)], fill=CRIMSON_T + (255,), width=6)
    draw_tracked(d, (66, 8), txt, fn, STEEL_T + (255,), 2, anchor_center=False)
    return over(f, im, cx, cy, a, scale=0.85 + 0.15 * a + 0.08 * math.exp(-(t - t0) * 10))


SMOKE_T = None


def overlays(f, t):
    global SMOKE_T
    # HOOK title with smoke
    if t < T_DEV:
        f = glitch_title(f, 'НАШ ПК', 170, CRIMSON_T, 540, 210, t, 0.05, T_DEV)
        f = glitch_title(f, 'У РЕЖИМІ ВИЖИВАННЯ', 70, STEEL_T, 540, 335, t, 0.55, T_DEV, var='SemiBold')
        if SMOKE_T is None:
            SMOKE_T = Smoke(21, 540, 150, rate=14, rise=(50, 110), spread=260, r0=10, grow=26, life=2.2)
        f = SMOKE_T.draw(f, t, 0.3, amt=0.7 * (1 - ss(T_DEV - 0.4, T_DEV, t)))
    if T_DEV <= t < T_LOAD:
        lt = t - T_DEV
        a = ease_out(lt / 0.3)
        f = over(f, text_img('ПРОЦЕС РОЗРОБКИ', 'oswald', 96, 'Bold', 6), 540, 300, a, shadow=0.7)
        f = over(f, text_img('ІЛЮСТРАЦІЯ', 'inter', 24, 'Medium', 6, (160, 166, 172)), 540, 380, a)
        # render progress card
        im = Image.new('RGBA', (760, 190), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        rr(d, [0, 0, 759, 189], 18, fill=(12, 13, 16, 235), outline=(80, 84, 92, 255), width=2)
        d.text((34, 40), 'РЕНДЕР СЦЕНИ', font=font('inter', 30, 'Bold'), fill=STEEL_T, anchor='lm')
        p = 0.12 + 0.01 * lt
        d.rectangle([34, 84, 726, 100], fill=(32, 34, 40))
        d.rectangle([34, 84, 34 + int(692 * p), 100], fill=CRIMSON_T)
        d.text((34, 140), f'{p * 100:.0f}%', font=font('inter', 28, 'SemiBold'), fill=(200, 205, 210), anchor='lm')
        d.text((726, 140), 'ЗАЛИШИЛОСЬ: ∞', font=font('inter', 28, 'SemiBold'), fill=CRIMSON_T, anchor='rm')
        f = over(f, im, 540, 990, ease_out((lt - 0.4) / 0.3), shadow=0.6)
    if T_LOAD <= t < T_RESOLVE:
        lt = t - T_LOAD
        if t < T_BOOM:
            heat = min(1.0, 0.5 + lt / 5.0)
            stats = [('CPU', 70 + 34 * heat, '°C'), ('RAM', 80 + 19 * heat, '%'), ('GPU', 85 + 14 * heat, '%')]
            for k, (n, v, u) in enumerate(stats):
                im = text_img(f'{n}  {v:.0f}{u}', 'oswald', 46, 'SemiBold', 4, CRIMSON_T if v > 95 else STEEL_T)
                f = over(f, im, 170, 160 + k * 60, ease_out((lt - k * 0.1) / 0.3) * (0.75 + 0.25 * (math.sin(t * 12) > 0)))
        f = boom_fx(f, t)
        f = glitch_title(f, 'ЗАЛІЗО', 220, CRIMSON_T, 540, 560, t, T_BOOM + 0.1, T_RESOLVE)
        f = glitch_title(f, 'ПОТРЕБУЄ ОНОВЛЕННЯ', 74, STEEL_T, 540, 720, t, wt('потребує') + 0.05, T_RESOLVE, var='SemiBold')
    if T_RESOLVE <= t < T_UI:
        f = glitch_title(f, 'МИ НЕ', 150, STEEL_T, 540, 520, t, wt('означає') - 0.2, T_UI)
        f = glitch_title(f, 'ЗУПИНЯЄМОСЬ', 150, CRIMSON_T, 540, 690, t, wt('зупиняємось') - 0.05, T_UI)
    if T_UI <= t < T_WINTER:
        chips = [('ВИПРАВЛЯЄМО', wt('Виправляємо')), ('ОПТИМІЗУЄМО', wt('оптимізуємо')), ('ТЕСТУЄМО', wt('тестуємо'))]
        for k, (txt, ta) in enumerate(chips):
            f = chip(f, txt, 540, 170 + k * 88, t, ta)
        f = over(f, text_img('НОВИЙ ІНТЕРФЕЙС  ·  КОНЦЕПТ', 'inter', 26, 'SemiBold', 6, (170, 176, 182)), 540, 1090, ease_out((t - T_UI) / 0.4))
    if T_WINTER <= t < 27.9:
        f = glitch_title(f, 'НЕ ВЕЛИКА СТУДІЯ', 100, STEEL_T, 540, 330, t, T_WINTER + 0.2, 27.9)
        f = glitch_title(f, 'МІЛЬЙОННИЙ БЮДЖЕТ', 84, (150, 156, 162), 540, 460, t, wt('мільйонним') - 0.1, 27.9)
        f = strike(f, 540, 462, 760, t, wt('бюджетом') + 0.1)
    if 27.9 <= t < T_BACK:
        f = glitch_title(f, 'ПРОСТО ЛЮДИ', 120, STEEL_T, 540, 330, t, 27.95, T_BACK)
        f = glitch_title(f, 'КРУТИЙ', 96, STEEL_T, 540, 480, t, wt('крутий') - 0.05, T_BACK)
        f = glitch_title(f, 'УКРАЇНСЬКИЙ DAYZ', 96, CRIMSON_T, 540, 590, t, wt('український') - 0.05, T_BACK)
    if t >= T_BACK:
        lt = t - T_BACK
        if t < T_TITLE:
            f = glitch_title(f, 'ВАША АКТИВНІСТЬ', 96, STEEL_T, 540, 240, t, wt('активність') - 0.3)
            f = glitch_title(f, '= НАШЕ ПАЛИВО', 96, CRIMSON_T, 540, 350, t, wt('мотивує') - 0.05)
        else:
            k = math.exp(-(t - T_TITLE) * 3)
            f = over(f, logo_frame(170, (t - T_TITLE - 0.3) / 1.0 if T_TITLE + 0.3 <= t <= T_TITLE + 1.3 else None), 540, 260, ease_out((t - T_TITLE) / 0.4))
            f = glitch_title(f, 'РОЗРОБКА', 160, STEEL_T, 540, 520, t, T_TITLE)
            f = glitch_title(f, 'ТРИВАЄ', 190, CRIMSON_T, 540, 700, t, T_TITLE + 0.35)
            c = ease_out((t - 36.8) / 0.3)
            if c > 0:
                f = chip(f, 'ЛАЙК = +1 FPS НАШОМУ ПК', 540, 1080, t, 36.8)
    return f


def disclaimer(f, t):
    on = [n for n, a, b in SCHED if a <= t < b and n in GEN]
    if on:
        f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 120, 0.45)
    return f


VIG = None
GRAIN = None


def frame(i):
    global VIG, GRAIN
    if VIG is None:
        VIG = vignette(0.6)
        GRAIN = grain_bank()
    t = i / FPS
    name, a, b = [s for s in SCHED if s[1] <= t < s[2]][0]
    f = render_scene(name, t, t - a)
    for th in HITS:
        if th <= t < th + 0.12 and th != T_BOOM:
            f = f + (1 - (t - th) / 0.12) * 0.22
    f = f * VIG + GRAPHITE * (1 - VIG) * 0.6
    f = f + GRAIN[i % len(GRAIN)][..., None] * 0.018
    if t < 0.1:
        f = f * ss(0.0, 0.1, t)
    f = overlays(f, t)
    R4.HITS = HITS
    f = R4.punch(f, t)
    if T_BOOM <= t < T_BOOM + 0.6:  # extra heavy shake
        k = math.exp(-(t - T_BOOM) * 6)
        dx, dy = int(26 * k * math.sin(t * 97)), int(20 * k * math.cos(t * 83))
        f = np.roll(np.roll(f, dx, 1), dy, 0)
    f = hero(f, t, i)
    f = R4.captions(f, t, CAP_Y)
    f = disclaimer(f, t)
    if t > DUR - 0.35:
        k = ss(DUR - 0.35, DUR, t)
        f = f * (1 - k) + GRAPHITE * k
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/chunk_{k:02d}.mp4"
    p = subprocess.Popen(["ffmpeg", "-y", "-v", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
                          "-c:v", "libx264", "-preset", "medium", "-crf", "15", "-pix_fmt", "yuv420p", "-profile:v", "high", out], stdin=subprocess.PIPE)
    t0 = time.time()
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
        if (i - i0) % 60 == 0:
            print(f"[{k}] {i - i0}/{i1 - i0} {time.time() - t0:.0f}s", flush=True)
    p.stdin.close()
    p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts)
            Image.fromarray(frame(int(round(tt * FPS)))).save(f"{OUT}/still_{tt:05.2f}.jpg", quality=88)
            print('saved', tt, flush=True)
    else:
        from multiprocessing import Pool
        NF = int(DUR * FPS)
        nw = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        nchunks = nw * 3
        bounds = [(k, NF * k // nchunks, NF * (k + 1) // nchunks) for k in range(nchunks)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{OUT}/list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done')
