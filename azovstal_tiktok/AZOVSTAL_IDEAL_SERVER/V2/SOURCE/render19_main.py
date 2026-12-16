
# ================================================================== VIDEO 19: «Ідеальний сервер DayZ» v2 — premium kinetic typography
import icons19 as IC
OUT = f"{WD}/out19"
CLD = f"{WD}/ep05/clips"
ORANGE = (222, 90, 14)
AMBER = (255, 184, 40)
ORF = np.array(ORANGE, np.float32) / 255
AMF = np.array(AMBER, np.float32) / 255
GREY = (150, 156, 164)
DIM = (110, 116, 124)
CAP_Y = 1430
rng0 = np.random.default_rng(19)


# ------------------------------------------------------------------ footage
def _nfr(name):
    return cache(('nfr', name), lambda: len(os.listdir(f"{CLD}/{name}")))


def _ld(name, j):
    key = ('cf', name, j)
    if key not in _C:
        _evict('cf')
        _C[key] = Image.open(f"{CLD}/{name}/{j + 1:04d}.jpg").convert('RGB')
    return _C[key]


def clipframe(name, u, sp=1.0):
    """frame at local time u (s); ping-pong so slow shots never freeze."""
    n = _nfr(name)
    x = u * sp * 30
    per = 2 * (n - 1)
    x = x % per
    if x > n - 1:
        x = per - x
    i = int(x); k = x - i
    a = _ld(name, i)
    if k > 0.05 and i + 1 < n:
        a = Image.blend(a, _ld(name, i + 1), k)
    return a


def view(name, u, sp, c0, c1, k, w, h, sat=0.85, con=1.28):
    (x0, y0, w0), (x1, y1, w1) = c0, c1
    cx, cy, cw = x0 + (x1 - x0) * k, y0 + (y1 - y0) * k, w0 + (w1 - w0) * k
    im = clipframe(name, u, sp)
    cw = min(cw, im.height * w / h * 0.985, im.width * 0.985)
    ch = cw * h / w
    cx = cl(cx, cw / 2, im.width - cw / 2); cy = cl(cy, ch / 2, im.height - ch / 2)
    v = im.resize((int(w), int(h)), Image.LANCZOS, box=(cx - cw / 2, cy - ch / 2, cx + cw / 2, cy + ch / 2))
    if cw < w * 0.8:
        v = v.filter(ImageFilter.UnsharpMask(1.6, 60, 2))
    a = grade(np.asarray(v, np.float32) / 255, sat, con, (1.0, 0.99, 1.03))
    lum = a.mean(-1, keepdims=True)
    a = a + np.clip(lum - 0.55, 0, 1) * np.array([0.08, 0.04, -0.03], np.float32) - np.clip(0.35 - lum, 0, 1) * np.array([0.04, 0.0, -0.05], np.float32)
    a = (a - 0.04) * 0.97
    return np.clip(a, 0, 1)


def bgfill(name, u, sp=0.3, dim=0.8, sat=0.4):
    key = ('bgf', name, int(u * 8))
    if key not in _C:
        _evict('bgf')
        im = clipframe(name, u, sp).resize((60, 34), Image.BILINEAR).filter(ImageFilter.GaussianBlur(2))
        big_ = im.resize((int(H * 60 / 34), H), Image.BILINEAR)
        x0 = (big_.width - W) // 2
        a = grade(np.asarray(big_.crop((x0, 0, x0 + W, H)), np.float32) / 255, sat, 1.0)
        _C[key] = a
    return _C[key] * (1 - dim) + BLACK * dim


def _rrmask(w, h, r):
    def mk():
        m = Image.new('L', (w * 3, h * 3), 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, w * 3 - 1, h * 3 - 1], r * 3, fill=255)
        return np.asarray(m.resize((w, h), Image.LANCZOS), np.float32)[..., None] / 255
    return cache(('rr', w, h, r), mk)


def card(f, a, cx, cy, op=1.0, scale=1.0, r=26, border=0.22, shadow=0.6):
    """composite a footage array as a rounded card with shadow + hairline border."""
    if op <= 0.01:
        return f
    h, w = a.shape[:2]
    if abs(scale - 1) > 0.004:
        w2, h2 = max(2, int(w * scale)), max(2, int(h * scale))
        a = np.asarray(Image.fromarray((a * 255).astype(np.uint8)).resize((w2, h2), Image.BILINEAR), np.float32) / 255
        h, w = h2, w2
    m = _rrmask(w, h, r)
    rgba = np.dstack([a, m[..., 0]])
    im = Image.fromarray((rgba * 255).astype(np.uint8), 'RGBA')
    if border > 0:
        d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, w - 1, h - 1], r, outline=(255, 255, 255, int(255 * border)), width=2)
    return over(f, im, cx, cy, op, shadow=shadow)


# ------------------------------------------------------------------ backgrounds / fx
def base(t, warm=0.0):
    def mk():
        yy = np.linspace(0, 1, H, dtype=np.float32)[:, None, None]
        g = np.array([14, 15, 18], np.float32) / 255 * (1 - yy) + np.array([24, 26, 31], np.float32) / 255 * yy
        return np.broadcast_to(g, (H, W, 3)).copy()
    f = cache('base', mk).copy()
    fog = cache('fog', lambda: _fog())
    off = int(t * 22) % fog.shape[1]
    fg = np.roll(fog, off, axis=1)[:H, :W]
    f = f + fg * (0.05 + 0.05 * warm) * (np.array([0.8, 0.85, 1.0], np.float32) * (1 - warm) + np.array([1.0, 0.6, 0.3], np.float32) * warm)
    return f


def _fog():
    r = np.random.default_rng(3)
    n = r.random((24, 14)).astype(np.float32)
    im = Image.fromarray((n * 255).astype(np.uint8)).resize((W, H), Image.BICUBIC).filter(ImageFilter.GaussianBlur(60))
    return np.asarray(im, np.float32)[..., None] / 255


def leak(f, k, x=0.5, col=None):
    """additive warm light leak."""
    if k <= 0.01:
        return f
    def mk():
        yy, xx = np.mgrid[0:H // 4, 0:W // 2].astype(np.float32)
        g = np.exp(-(((xx - W // 4) / (W * 0.22)) ** 2 + ((yy - H // 8) / (H * 0.18)) ** 2))
        im = Image.fromarray((g * 255).astype(np.uint8)).resize((W * 2, H), Image.BICUBIC)
        return np.asarray(im, np.float32)[..., None] / 255
    g = cache('leak', mk)
    x0 = int((1 - x) * W)
    c = np.array([1.0, 0.55, 0.22], np.float32) if col is None else col
    return f + g[:, x0:x0 + W] * c * 0.7 * k


def dblur(f, px):
    """horizontal motion blur."""
    if px < 2:
        return f
    n = 7
    acc = np.zeros_like(f)
    for k in range(n):
        acc += np.roll(f, int((k - n // 2) * px / n), axis=1)
    return acc / n


def zoomf(f, s, blur=0.0):
    if abs(s - 1) < 0.003 and blur < 0.5:
        return f
    im = Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8))
    if s >= 1:
        w2, h2 = int(W / s), int(H / s)
        im = im.crop(((W - w2) // 2, (H - h2) // 2, (W - w2) // 2 + w2, (H - h2) // 2 + h2)).resize((W, H), Image.BILINEAR)
    else:
        sm = im.resize((int(W * s), int(H * s)), Image.BILINEAR)
        can = Image.new('RGB', (W, H), tuple(int(c * 255) for c in BLACK))
        can.paste(sm, ((W - sm.width) // 2, (H - sm.height) // 2)); im = can
    if blur > 0.5:
        im = im.filter(ImageFilter.GaussianBlur(blur))
    return np.asarray(im, np.float32) / 255


def shake(f, amp, t):
    if amp < 0.5:
        return f
    dx = int(amp * math.sin(t * 91.0)); dy = int(amp * 0.7 * math.cos(t * 77.0))
    return np.roll(np.roll(f, dx, axis=1), dy, axis=0)


def chroma(f, px):
    if px < 1:
        return f
    g = f.copy()
    g[..., 0] = np.roll(f[..., 0], int(px), axis=1)
    g[..., 2] = np.roll(f[..., 2], -int(px), axis=1)
    return g


def brackets(f, x0, y0, x1, y1, a, L=46, col=(236, 238, 240), th=3):
    if a <= 0.01:
        return f
    for (x, y, sx, sy) in [(x0, y0, 1, 1), (x1, y0, -1, 1), (x0, y1, 1, -1), (x1, y1, -1, -1)]:
        f = bar(f, min(x, x + sx * L), y - (th if sy < 0 else 0), L, th, col, a)
        f = bar(f, x - (th if sx < 0 else 0), min(y, y + sy * L), th, L, col, a)
    return f


# ------------------------------------------------------------------ type
def big(txt, size=84, var='SemiBold', tr=10):
    return metal_text(txt, size, 'oswald', var, tr)


def light(txt, size=46, col=COLD, tr=10):
    return text_img(txt, 'oswald', size, 'Light', tr, col, pad=20)


def ovl(txt, col=MUTED):
    def mk():
        tx = text_img(txt, 'inter', 24, 'SemiBold', 9, col, pad=14)
        can = Image.new('RGBA', (tx.width + 40, tx.height), (0, 0, 0, 0))
        ImageDraw.Draw(can).rectangle([14, tx.height // 2 - 2, 30, tx.height // 2 + 1], fill=ORANGE + (255,))
        can.alpha_composite(tx, (36, 0))
        return can
    return cache(('ovl19', txt, col), mk)


def sweep_img(im, u):
    """diagonal light sweep across a text image (u 0..1)."""
    if not (0 < u < 1):
        return im
    a = np.asarray(im, np.float32).copy()
    h, w = a.shape[:2]
    xx = np.arange(w, dtype=np.float32)[None, :] + np.arange(h, dtype=np.float32)[:, None] * 0.35
    c = u * (w + h * 0.35 + 200) - 100
    g = np.exp(-((xx - c) / 38) ** 2)
    a[..., :3] = np.clip(a[..., :3] + g[..., None] * 150 * (a[..., 3:] / 255), 0, 255)
    return Image.fromarray(a.astype(np.uint8), 'RGBA')


def kin(f, im, cx, cy, t, t0, t1=None, dur=0.5, sweep=None, shadow=0.7, scale=1.0, fitit=True):
    """premium mask reveal: rises out of an invisible baseline + de-blur; exit lifts and fades."""
    if t < t0:
        return f
    if fitit:
        im = fit(im, cx, cy)
    u = cl((t - t0) / dur)
    a = eo(u)
    e = ss(t1 - 0.32, t1, t) if t1 is not None else 0.0
    if e >= 0.999:
        return f
    h = im.height
    off = (1 - a) * h * 0.55 - e * h * 0.35
    vis = a * (1 - e)
    if sweep is not None and t >= sweep:
        im = sweep_img(im, (t - sweep) / 0.9)
    # clip to the baseline box so the text emerges from a line
    if a < 0.999 or e > 0.001:
        can = Image.new('RGBA', im.size, (0, 0, 0, 0))
        can.alpha_composite(im, (0, int(max(0, off))) if off >= 0 else (0, 0))
        if off < 0:
            can = Image.new('RGBA', im.size, (0, 0, 0, 0)); can.alpha_composite(im.crop((0, int(-off), im.width, im.height)), (0, 0))
        im = can
    return over(f, im, cx, cy, min(1, vis * 1.4), blur=(1 - a) * 5 + e * 4, shadow=shadow, scale=scale)


def slam(f, im, cx, cy, t, t0, t1=None, shadow=0.75, sweep=True):
    if t < t0:
        return f
    im = fit(im, cx, cy)
    u = t - t0
    e = ss(t1 - 0.25, t1, t) if t1 is not None else 0.0
    if e >= 0.999:
        return f
    if sweep and 0.15 < u < 1.05:
        im = sweep_img(im, (u - 0.15) / 0.9)
    sc = 1 + 0.45 * (1 - eo(u / 0.2))
    return over(f, im, cx, cy - e * 20, min(1, u / 0.07) * (1 - e), scale=sc, blur=(1 - eo(u / 0.15)) * 3 + e * 5, shadow=shadow)


def pop(f, im, cx, cy, t, t0, t1=None, dur=0.35, shadow=0.6, base_scale=1.0, op=1.0):
    if t < t0:
        return f
    u = (t - t0) / dur
    e = ss(t1 - 0.25, t1, t) if t1 is not None else 0.0
    if e >= 0.999:
        return f
    sc = (0.4 + 0.6 * eob(u)) * base_scale * (1 - 0.15 * e)
    return over(f, im, cx, cy, min(1, u * 2) * (1 - e) * op, scale=sc, shadow=shadow)


def status_img(txt, col=(240, 150, 70)):
    def mk():
        tx = text_img(txt, 'inter', 24, 'Bold', 9, col, pad=14)
        can = Image.new('RGBA', (tx.width + 30, tx.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        r = 7; cy = tx.height // 2
        d.ellipse([10, cy - r, 10 + 2 * r, cy + r], fill=col + (255,))
        can.alpha_composite(tx, (24, 0))
        return can
    return cache(('st19', txt, col), mk)


def chip_lbl(txt, size=26, col=WHITE, border=(255, 255, 255, 70)):
    return pill(txt, size, (12, 13, 16, 200), col, border, 'inter', 'Bold', 6)


def strike(f, cx, cy, w, k, col=(210, 46, 58), th=5):
    if k <= 0:
        return f
    return bar(f, cx - w / 2, cy - th / 2, w * k, th, col, 1.0)


# ================================================================== SCENES
def sc_hook(t):
    f = bgfill('town', t, 0.25, 0.80) * 0.9 + base(t) * 0.1
    f = zoomf(f, 1.0 + 0.03 * t)
    f = kin(f, ovl('AZOVSTAL DAYZ  ·  UKRAINIAN VANILLA+'), 540, 300, t, 0.2, None, 0.6)
    f = kin(f, light('ЯКИМ МАЄ БУТИ', 54, COLD, 16), 540, 640, t, 0.5, None, 0.55)
    f = slam(f, big('ІДЕАЛЬНИЙ', 168, 'SemiBold', 12), 540, 790, t, wt('ідеальний') - 0.06)
    f = kin(f, big('СЕРВЕР DAYZ?', 104, 'SemiBold', 14), 540, 945, t, wt('сервер') - 0.05, None, 0.45, sweep=wt('сервер') + 0.4)
    w = 260 * eo(cl((t - 2.9) / 0.6))
    f = hline(f, 540, 1035, w, 1.0, ORANGE, 4)
    f = brackets(f, 150, 540, 930, 1080, ease(cl((t - 0.6) / 0.8)) * 0.5)
    return f


ROWTXT = 'PVP   ·   ТРЕЙДЕРИ   ·   СОТНІ ЗБРОЇ   ·   МІТКИ   ·   GPS'


def _row(hi):
    def mk():
        col = (255, 196, 120) if hi else (150, 156, 164)
        tx = text_img(ROWTXT, 'inter', 30, 'SemiBold', 2, col, pad=12)
        can = Image.new('RGBA', (900, 84), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        d.rounded_rectangle([0, 6, 899, 77], 14, fill=(34, 26, 20, 230) if hi else (22, 24, 28, 210), outline=(222, 90, 14, 200) if hi else (255, 255, 255, 30), width=2)
        d.ellipse([22, 36, 34, 48], fill=(222, 90, 14, 255) if hi else (90, 96, 104, 255))
        can.alpha_composite(tx, (52, 42 - tx.height // 2))
        return can
    return cache(('row', hi), mk)


def sc_list(t):
    f = base(t)
    t0 = T_LIST
    f = kin(f, ovl('СПИСОК СЕРВЕРІВ'), 540, 300, t, wt('список') - 0.2, None, 0.45)
    lock = wt('одне') - 0.05
    pos = 640 * (1 - math.exp(-(t - t0) * 0.9))
    if t > lock:
        pos = 640 * (1 - math.exp(-(lock - t0) * 0.9))
    for k in range(-2, 13):
        y = 420 + k * 96 - (pos % 96) - 96 * int(pos // 96) % 96
        y = 420 + k * 96 - (pos % 96)
        if y < 340 or y > 1330:
            continue
        idx = k + int(pos // 96)
        app = cl((t - t0 - 0.05 * (k + 2)) / 0.3)
        hi = t > lock + 0.04 * (k + 2)
        edge = min(1, (y - 340) / 90, (1330 - y) / 90)
        op = ease(app) * edge * (0.85 if not hi else 1.0)
        f = over(f, _row(hi), 540, y, op)
    if t > lock:
        k = ease(cl((t - lock) / 0.4))
        f[640:1000] = f[640:1000] * (1 - 0.55 * k)
        f = slam(f, big('ОДНЕ Й ТЕ САМЕ', 104, 'SemiBold', 12), 540, 820, t, lock + 0.05)
    return f


NOISE_W = [('сотні', 'rifle', 'СОТНІ ВИДІВ ЗБРОЇ'), ('трейдери', 'bag', 'ТРЕЙДЕРИ'), ('групи', 'people', 'ГРУПИ'),
           ('мітки', 'pin', 'МІТКИ'), ('інтерактивні', 'map', 'ІНТЕРАКТИВНІ КАРТИ')]


def icon(kind, s):
    return {'rifle': lambda: IC.rifle(int(s * 1.5)), 'bag': lambda: IC.bag(s), 'people': lambda: IC.people(int(s * 1.2)),
            'pin': lambda: IC.pin(int(s * 0.7)), 'map': lambda: IC.mapfold(s), 'mod': lambda: chip_lbl('+ МОД', 24, AMBER, (222, 90, 14, 200))}[kind]()


_SPR = []
_r = np.random.default_rng(7)
for k in range(70):
    kind = ['rifle', 'bag', 'people', 'pin', 'map', 'mod', 'mod'][k % 7]
    _SPR.append(dict(kind=kind, x=int(_r.uniform(130, 950)), y=int(_r.uniform(380, 1320)), rot=int(_r.uniform(-14, 14)),
                     s=int(_r.choice([70, 90, 110])), t=T_NOISE + 0.25 + k * 0.058))


def _spr_img(sp):
    return cache(('spr', sp['kind'], sp['s'], sp['rot']), lambda: icon(sp['kind'], sp['s']).rotate(sp['rot'], Image.BICUBIC, expand=True))


def sc_noise(t):
    h = ss(T_NOISE, T_QUIET - 0.3, t)
    f = base(t, warm=h)
    f = leak(f, 0.15 + 0.35 * h, 0.5 + 0.3 * math.sin(t * 1.7))
    for sp in _SPR:
        if t >= sp['t']:
            f = pop(f, _spr_img(sp), sp['x'], sp['y'], t, sp['t'], None, 0.25, 0.5, 1.0, 0.55 + 0.35 * h)
    times = [wt(w) - 0.05 for w, _, _ in NOISE_W] + [T_QUIET]
    for i, (w, kind, lab) in enumerate(NOISE_W):
        a, b = times[i], times[i + 1]
        if a <= t < b + 0.3:
            out = ss(b - 0.05, b + 0.25, t)
            im = icon(kind, 300)
            sc = (0.5 + 0.5 * eob((t - a) / 0.3)) * (1 - 0.5 * out)
            f = over(f, im, 540, 720 - out * 120, (1 - out), scale=sc, shadow=0.8)
            f = slam(f, big(lab, 84, 'SemiBold', 10), 540, 1060, t, a + 0.02, b + 0.05, sweep=False)
    f = chroma(f, 10 * h * h)
    f = shake(f, 16 * h * h, t)
    fl = ss(T_QUIET - 0.3, T_QUIET - 0.02, t)
    f = f * (1 - fl) + fl * 1.0
    return f


def sc_quiet(t):
    f = BLACK * 0.5 + np.zeros((H, W, 3), np.float32)
    up = ease(cl((t - (wt('для', T_QUIET) - 0.2)) / 0.7))
    if t > wt('для', T_QUIET) - 0.4:
        k = ease(cl((t - (wt('для', T_QUIET) - 0.4)) / 1.2))
        a = view('air', t - T_QUIET, 0.45, (640, 440, 1150), (640, 425, 900), cl((t - T_QUIET - 2) / 4), 1000, 520)
        f = card(f, a, 540, 960, k, 1.06 - 0.06 * k, shadow=0.7)
        f = kin(f, chip_lbl('ЛОКАЛЬНИЙ ТЕСТ  ·  АЕРОДРОМ', 22, COLD), 540, 1265, t, wt('для', T_QUIET) + 0.3, None, 0.4)
    w = 560 * eo(cl((t - T_QUIET - 0.25) / 0.7)) * (1 - 0.6 * up)
    f = hline(f, 540, 760 - 330 * up, w, 1.0, ORANGE, 3)
    f = kin(f, light('АЛЕ ЧИ СПРАВДІ', 56, COLD, 18), 540, 680 - 330 * up, t, wt('але') - 0.05, None, 0.55)
    f = kin(f, big('ВСЕ ЦЕ ПОТРІБНО?', 100, 'SemiBold', 10), 540, 840 - 330 * up, t, wt('все', T_QUIET) - 0.1, None, 0.55, sweep=wt('потрібно') + 0.2)
    return f


def sc_q1(t):
    f = base(t)
    f = kin(f, ovl('НАВІЩО?  ·  01'), 540, 300, t, T_Q1 + 0.15, None, 0.45)
    ta = wt('десятки') - 0.05
    tv = wt('ванільний') - 0.08
    f = kin(f, light('ДЕСЯТКИ НОВИХ АВТОМАТІВ', 46, COLD, 10), 540, 420, t, ta, tv + 0.2, 0.45)
    cols, rows = 4, 7
    keep = (1, 3)
    fall = ease(cl((t - tv) / 0.7))
    for r_ in range(rows):
        for c_ in range(cols):
            st0 = ta + 0.03 * (r_ * cols + c_)
            if t < st0:
                continue
            x = 195 + c_ * 230; y = 530 + r_ * 100
            if (c_, r_) == keep:
                k = ease(cl((t - tv) / 0.6))
                xx = x + (540 - x) * k; yy = y + (790 - y) * k
                sc = 1 + 2.2 * k
                f = pop(f, IC.rifle(190), xx, yy, t, st0, None, 0.25, 0.6 * (1 - k) + 0.8 * k, sc)
                continue
            yy = y + fall * fall * (500 + 60 * c_)
            f = pop(f, IC.rifle(190, (150, 156, 164, 255)), x, yy, t, st0, None, 0.25, 0.4, 1.0, 1 - fall)
    if t > tv + 0.35:
        f = hline(f, 540, 935, 360 * eo(cl((t - tv - 0.35) / 0.5)), 1.0, ORANGE, 4)
        f = pop(f, IC.check(78), 540, 1010, t, tv + 0.45, None, 0.35)
    f = kin(f, big('ВАНІЛЬНИЙ АРСЕНАЛ', 92, 'SemiBold', 10), 540, 1120, t, tv + 0.1, None, 0.5, sweep=tv + 0.6)
    f = kin(f, light('І ТАК РІЗНОМАНІТНИЙ', 40, MUTED, 14), 540, 1215, t, wt('різноманітний') - 0.1, None, 0.45)
    return f


def sc_q2(t):
    f = base(t)
    f = kin(f, ovl('НАВІЩО?  ·  02'), 540, 300, t, T_Q2 + 0.1, None, 0.45)
    u = t - T_Q2
    k = cl(u / (T_Q3 - T_Q2))
    a = view('pzmap', u + 2.0, 1.0, (640, 345, 1240), (640, 345, 980), ease(k), 980, 640, 0.85, 1.1)
    ent = ease(cl(u / 0.5))
    f = card(f, a, 540, 760, ent, 0.94 + 0.06 * ent)
    f = kin(f, chip_lbl('PROJECT ZERO  ·  СУПУТНИКОВА КАРТА', 20, COLD), 540, 1150, t, T_Q2 + 0.4, None, 0.4)
    tk = wt('карту') - 0.05
    f = brackets(f, 70, 460, 1010, 1060, ease(cl((t - tk) / 0.35)) * 0.9, 60, (255, 196, 120), 4)
    f = pop(f, chip_lbl('КАРТА', 30, WHITE, (222, 90, 14, 220)), 230, 500, t, tk, None, 0.3)
    tc = wt('компас') - 0.08
    if t >= tc:
        uu = t - tc
        ang = -260 * (1 - eo(uu / 1.6)) + 6 * math.sin(uu * 5) * math.exp(-uu * 1.5)
        f = pop(f, IC.compass(250, ang), 850, 920, t, tc, None, 0.35, 0.75)
        f = pop(f, chip_lbl('КОМПАС', 26, WHITE, (222, 90, 14, 220)), 640, 1000, t, tc + 0.15, None, 0.3)
    tg = wt('gps') - 0.08
    tm = wt('мод', T_Q2) - 0.05
    if t >= tg:
        uu = t - tg
        dy = -260 * (1 - eob(uu / 0.45)) if uu < 0.45 else 0
        dead = ease(cl((t - tm) / 0.3))
        pin_im = IC.pin(110, (222, 90, 14, 255) if dead < 0.5 else (120, 124, 130, 255), 'GPS')
        for rr in range(2):
            ph = ((uu * 0.9 + rr * 0.5) % 1.0)
            if dead < 0.5 and uu > 0.4:
                f = glow_disc(f, 540, 735, 40 + 120 * ph, ORF, 0.12 * (1 - ph))
        f = over(f, pin_im, 540, 690 + dy, min(1, uu * 4), shadow=0.7)
        if t >= tm:
            f = pop(f, IC.cross(150), 540, 690, t, tm, None, 0.25)
            f = kin(f, light('МОД ПОКАЗУЄ ВСЕ ЗА ТЕБЕ', 42, (190, 195, 202), 8), 540, 1240, t, tm + 0.05, None, 0.4)
            f = strike(f, 540, 1240, 600, ease(cl((t - wt('тебе', T_Q2)) / 0.35)))
    return f


OLIVE = (92, 104, 70)


def sc_q3(t):
    f = base(t)
    f = kin(f, ovl('НАВІЩО?  ·  03'), 540, 300, t, T_Q3 + 0.1, None, 0.45)
    f = kin(f, big('ВПІЗНАЙ СВОЇХ', 88, 'SemiBold', 12), 540, 420, t, wt('впізнавати') - 0.1, None, 0.5, sweep=wt('впізнавати') + 0.5)
    ent = ease(cl((t - T_Q3 - 0.2) / 0.6))
    kc = round(ease(cl((t - wt('одягом') + 0.1) / 0.6)) * 6) / 6
    cloth = tuple(int(GREY[i] + (OLIVE[i] - GREY[i]) * kc) for i in range(3))
    kb = round(ease(cl((t - wt("пов'язками") + 0.05) / 0.4)) * 5) / 5
    for x, flip in [(400, False), (680, True)]:
        f = over(f, IC.person(540, cloth, kb, flip), x, 830 + (1 - ent) * 60, ent, shadow=0.6)
    if kc > 0:
        f = pop(f, chip_lbl('ОДЯГ', 26), 540, 1145, t, wt('одягом') + 0.1, wt("пов'язками") + 0.05, 0.3)
    if kb > 0:
        tb = wt("пов'язками")
        lw = ease(cl((t - tb - 0.15) / 0.35))
        f = bar(f, 220, 740, 105 * lw, 3, ORANGE, 1.0)
        f = bar(f, 772, 740, 105 * lw, 3, ORANGE, 1.0)
        f = pop(f, chip_lbl("ПОВ'ЯЗКА", 24, WHITE, (222, 90, 14, 220)), 190, 690, t, tb + 0.3, None, 0.3)
        f = pop(f, chip_lbl("ПОВ'ЯЗКА", 24, WHITE, (222, 90, 14, 220)), 890, 690, t, tb + 0.35, None, 0.3)
    tn = wt('над', T_Q3) - 0.05
    tx = wt('нікнейм') + 0.1
    if t >= tn:
        bob = 6 * math.sin(t * 3)
        dead = ease(cl((t - tx) / 0.4))
        for x in (400, 680):
            f = pop(f, IC.tag('NICKNAME', 26), x, 515 + bob, t, tn + (0.1 if x > 500 else 0), None, 0.3, 0.6, 1.0, 1 - 0.6 * dead)
            if t >= tx:
                f = pop(f, IC.cross(70), x, 515 + bob, t, tx + (0.08 if x > 500 else 0), None, 0.22)
    return f


ATM_CUTS = [  # (start, clip, sp, c0, c1, label)
    (T_ATM, 'town', 0.22, (380, 175, 600), (390, 170, 460), None),
    (wt('справжню') - 0.1, 'winter', 0.18, (440, 150, 340), (450, 148, 290), 'ФОН ГОЛОВНОГО МЕНЮ AZOVSTAL'),
    (wt('коли') - 0.1, 'air', 0.35, (640, 440, 1150), (650, 430, 820), 'ЛОКАЛЬНИЙ ТЕСТ'),
    (wt('кожна', T_ATM + 6) - 0.1, 'pzmap', 1.0, (640, 340, 1000), (640, 345, 720), 'PROJECT ZERO'),
    (wt('а', T_ATM + 8) - 0.1, 'town', 0.25, (330, 168, 460), (345, 168, 390), None),
]
ATM_W = [('ЦІННІСТЬ', 'цінність'), ('НЕБЕЗПЕКА', 'небезпечною'), ('НАСЛІДКИ', 'наслідки')]


def _atm_card(i, t):
    s0, name, sp, c0, c1, lab = ATM_CUTS[i]
    s1 = ATM_CUTS[i + 1][0] if i + 1 < len(ATM_CUTS) else T_PHIL
    u = t - s0
    return view(name, max(0, u), sp, c0, c1, ease(cl(u / max(0.5, s1 - s0))), 1000, 620)


def sc_atm(t):
    f = bgfill('town', t, 0.2, 0.86) * 0.7 + base(t) * 0.3
    i = max(j for j, c in enumerate(ATM_CUTS) if c[0] <= t + 1e-6) if t >= ATM_CUTS[0][0] else 0
    s0 = ATM_CUTS[i][0]
    d = 0.32
    if i > 0 and t < s0 + d:
        k = ease(cl((t - s0) / d))
        f = card(f, _atm_card(i - 1, t), 540 - 1100 * k, 760, 1.0)
        f = card(f, _atm_card(i, t), 540 + 1100 * (1 - k), 760, 1.0)
        f[440:1080] = dblur(f[440:1080], 110 * math.sin(math.pi * k))
        f = leak(f, 0.5 * math.sin(math.pi * k), 0.5)
    else:
        f = card(f, _atm_card(i, t), 540, 760, 1.0, 1.0 + 0.012 * (t - s0))
    lab = ATM_CUTS[i][5]
    if lab:
        f = kin(f, chip_lbl(lab, 20, COLD), 540, 1100, t, s0 + 0.25, (ATM_CUTS[i + 1][0] if i + 1 < len(ATM_CUTS) else T_PHIL) + 0.05, 0.35)
    ta, tb = wt('дрібниці') - 0.1, wt('атмосферу') - 0.1
    f = kin(f, big('ДРІБНИЦІ', 96, 'SemiBold', 14), 540, 340, t, ta, tb, 0.45, sweep=ta + 0.4)
    f = kin(f, big('АТМОСФЕРА', 96, 'SemiBold', 14), 540, 340, t, tb + 0.05, wt('цінність') - 0.15, 0.45, sweep=tb + 0.5)
    for n, (txt, wd) in enumerate(ATM_W):
        a = wt(wd) - 0.05
        b = wt(ATM_W[n + 1][1]) - 0.1 if n + 1 < len(ATM_W) else T_PHIL + 0.1
        f = kin(f, T(f'0{n + 1}', 30, ORANGE, 'inter', 'Bold', 6), 540, 1140, t, a, b, 0.35)
        f = slam(f, big(txt, 100, 'SemiBold', 16), 540, 1245, t, a + 0.03, b)
        f = kin(f, big(txt, 96, 'SemiBold', 14), 540, 340, t, a, b, 0.4) if False else f
    return f


def _mods_row():
    return cache('modsrow', lambda: text_img('МОДІВ   МОДІВ   МОДІВ   МОДІВ   МОДІВ   МОДІВ', 'oswald', 92, 'SemiBold', 8, (84, 88, 96), pad=10))


def sc_phil(t):
    f = base(t)
    ta = wt('ідеальний', T_PHIL) - 0.1
    tA = wt('а', T_PHIL + 3) - 0.08
    f = kin(f, light('ІДЕАЛЬНИЙ СЕРВЕР —', 50, COLD, 14), 540, 380, t, ta, tA + 0.1, 0.5)
    f = kin(f, light('НЕ ТОЙ, ДЕ НАЙБІЛЬШЕ', 50, COLD, 14), 540, 455, t, wt('не', T_PHIL) - 0.05, tA + 0.1, 0.5)
    tm = wt('найбільше') - 0.05
    wipe = ease(cl((t - tA) / 0.6))
    if t >= tm and wipe < 1:
        row = _mods_row()
        for r_ in range(8):
            st0 = tm + 0.07 * r_
            if t < st0:
                continue
            y = 580 + r_ * 92
            if (y - 560) / 760 < wipe:
                continue
            dx = (1 if r_ % 2 else -1) * (t - tm) * 60 + (r_ % 2) * 120 - 60
            f = over(f, row, 540 + dx, y, ease(cl((t - st0) / 0.2)) * (0.5 + 0.5 * (r_ == 3)))
        if 0 < wipe < 1:
            yl = 560 + 760 * wipe
            f = bar(f, 0, yl, W, 4, ORANGE, 1.0)
            f = glow_disc(f, 540, yl, 300, ORF, 0.15)
    if t >= tm and t < tA + 0.2:
        f = slam(f, big('МОДІВ', 150, 'SemiBold', 14), 540, 860, t, tm + 0.05, tA + 0.15, sweep=False)
    f = kin(f, light('А ТОЙ, ДЕ', 52, COLD, 14), 540, 620, t, tA + 0.15, None, 0.5)
    f = kin(f, light('КОЖНА МОДИФІКАЦІЯ МАЄ', 52, COLD, 14), 540, 700, t, wt('кожна', T_PHIL + 4) - 0.1, None, 0.5)
    ts_ = wt('сенс') - 0.08
    if t > ts_:
        f = glow_disc(f, 540, 880, 330, ORF, 0.16 * ease(cl((t - ts_) / 0.6)))
    f = slam(f, big('СЕНС', 270, 'SemiBold', 24), 540, 880, t, ts_)
    f = hline(f, 540, 1040, 300 * eo(cl((t - ts_ - 0.2) / 0.5)), 1.0, ORANGE, 5)
    return f


def sc_az(t):
    u = t - T_AZ
    f = bgfill('logo', u, 0.85, 0.85) * 0.6 + base(t) * 0.4
    a = view('logo', u + 0.3, 0.85, (360, 178, 540), (360, 178, 430), ease(cl(u / 4.4)), 1000, 560, 0.9, 1.1)
    ent = ease(cl(u / 0.6))
    f = card(f, a, 540, 760, ent, 0.92 + 0.08 * ent)
    f = kin(f, light('ЗА ЦІЄЮ ФІЛОСОФІЄЮ МИ СТВОРЮЄМО', 40, COLD, 12), 540, 360, t, wt('саме', T_AZ) - 0.05, None, 0.5)
    tz = wt('azovstal', T_AZ) - 0.1
    f = slam(f, big('AZOVSTAL', 170, 'SemiBold', 20), 540, 1170, t, tz)
    f = hline(f, 540, 1275, 320 * eo(cl((t - tz - 0.25) / 0.5)), 1.0, ORANGE, 4)
    if tz < t < tz + 0.5:
        f = leak(f, 0.6 * math.sin(math.pi * (t - tz) / 0.5), 0.5)
    return f


PILLARS = [('БЕЗ ТРЕЙДЕРІВ', 'трейдерів', 'bag'), ('ВЛАСНА ЕКОНОМІКА', 'економікою', 'coins'),
           ('МЕХАНІКИ ВИЖИВАННЯ', 'механіками', 'fire'), ('ТАКТИЧНИЙ PvP', 'тактичним', 'xh')]


def _pillar(i):
    txt, _, kind = PILLARS[i]
    def mk():
        can = Image.new('RGBA', (760, 140), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        d.rounded_rectangle([0, 4, 759, 135], 22, fill=(20, 22, 26, 228), outline=(255, 255, 255, 40), width=2)
        d.rectangle([0, 30, 5, 110], fill=ORANGE + (255,))
        ic = {'bag': IC.bag(92), 'coins': IC.coins(104), 'fire': IC.fire(96), 'xh': IC.crosshair(96)}[kind]
        can.alpha_composite(ic, (44, 70 - ic.height // 2))
        if kind == 'bag':
            cx_ = IC.cross(96); can.alpha_composite(cx_, (44, 70 - 48))
        tx = text_img(txt, 'oswald', 40, 'SemiBold', 3, (238, 240, 242), pad=12)
        can.alpha_composite(tx, (180, 70 - tx.height // 2))
        nx = text_img(f'0{i + 1}', 'inter', 24, 'Bold', 4, (222, 90, 14), pad=10)
        can.alpha_composite(nx, (730 - nx.width + 10, 70 - nx.height // 2))
        return can
    return cache(('pillar', i), mk)


def sc_pil(t):
    u = t - T_PIL
    f = base(t)
    f = kin(f, light('УКРАЇНСЬКИЙ', 52, COLD, 22), 540, 330, t, wt('український') - 0.1, None, 0.45)
    f = slam(f, big('VANILLA+', 150, 'SemiBold', 18), 540, 450, t, wt('vanilla+') - 0.05)
    tp = wt('трейдерів') - 0.15
    out = ease(cl((t - tp + 0.4) / 0.5))
    if out < 1:
        nm = 'menu' if u < 1.6 else 'settings'
        a = view(nm, u, 0.5, (360, 175, 690), (320, 175, 560), ease(cl(u / 3)), 900, 470, 0.85, 1.1)
        ent = ease(cl(u / 0.5))
        f = card(f, a, 540, 840 - out * 60, ent * (1 - out), 0.95 + 0.05 * ent)
        f = kin(f, chip_lbl('ГОЛОВНЕ МЕНЮ AZOVSTAL  ·  УКРАЇНСЬКОЮ', 20, COLD), 540, 1110, t, T_PIL + 0.3, tp, 0.4)
    for i, (txt, wd, kind) in enumerate(PILLARS):
        a = wt(wd, T_PIL) - 0.12
        if t < a:
            continue
        k = eo(cl((t - a) / 0.45))
        y = 650 + i * 160
        f = over(f, _pillar(i), 470 + (1 - k) * 160, y, k * (1 - ss(T_CAND - 0.3, T_CAND + 0.1, t)), shadow=0.6, blur=(1 - k) * 4)
    f = kin(f, status_img('КОНЦЕПЦІЯ ПРОЄКТУ  ·  СЕРВЕР У РОЗРОБЦІ'), 540, 1300, t, tp + 0.3, None, 0.4)
    return f


def sc_cand(t):
    u = t - T_CAND
    f = bgfill('town', u, 0.2, 0.86) * 0.7 + base(t) * 0.3
    cut = wt('наш', T_CAND) - 0.1
    if t < cut:
        a = view('town', u, 0.25, (300, 165, 440), (320, 168, 380), ease(cl(u / 3.0)), 1000, 600)
    else:
        a = view('air', t - cut, 0.4, (640, 430, 1000), (640, 425, 780), ease(cl((t - cut) / 3.6)), 1000, 600)
    ent = ease(cl(u / 0.5))
    f = card(f, a, 540, 810, ent, 0.94 + 0.06 * ent)
    f = kin(f, light('ЯКЩО ТИ ШУКАЄШ САМЕ ТАКИЙ', 44, COLD, 12), 540, 340, t, wt('шукаєш') - 0.2, None, 0.45)
    f = kin(f, big('DAYZ', 110, 'SemiBold', 24), 540, 440, t, wt('dayz', T_CAND) - 0.1, None, 0.45, sweep=wt('dayz', T_CAND) + 0.4)
    ti = wt('ідеальним', T_CAND) - 0.1
    if t >= ti - 0.6:
        kk = ease(cl((t - ti + 0.6) / 0.7))
        f = over(f, IC.crosshair(260, (236, 238, 240, 255), round(kk, 1)), 540, 810, kk * 0.9, shadow=0.5)
    f = slam(f, big('ІДЕАЛЬНИЙ КАНДИДАТ', 90, 'SemiBold', 10), 540, 1200, t, ti)
    return f


def _icon_row(kind, txt):
    def mk():
        if kind == 'dc':
            b = dc_badge(46)
        else:
            s = 46
            im = Image.new('RGBA', (s * 3, s * 3), (0, 0, 0, 0))
            d = ImageDraw.Draw(im)
            d.rounded_rectangle([0, s * 0.35, s * 3 - 1, s * 2.65], int(s * 0.7), fill=(226, 34, 34, 255))
            d.polygon([(s * 1.2, s * 1.05), (s * 1.2, s * 1.95), (s * 1.95, s * 1.5)], fill=(255, 255, 255, 255))
            b = padim(im.resize((s, s), Image.LANCZOS))
        tx = text_img(txt, 'inter', 34, 'SemiBold', 2, (226, 230, 236), pad=14)
        can = Image.new('RGBA', (b.width + tx.width + 6, max(b.height, tx.height)), (0, 0, 0, 0))
        can.alpha_composite(b, (0, (can.height - b.height) // 2))
        can.alpha_composite(tx, (b.width - 10, (can.height - tx.height) // 2))
        return can
    return cache(('irow', kind, txt), mk)


T_LOGO = T_FIN + 0.3
T_ACC = T_LOGO + 0.6


def sc_fin(t):
    u = (t - T_FIN) / (DUR - T_FIN)
    f = bgfill('town', t - T_FIN, 0.15, 0.82) * 0.75 + base(t) * 0.25
    f = zoomf(f, 1.0 + 0.05 * u)
    tl = T_LOGO
    if t >= tl:
        su = cl((t - tl) / 1.4)
        al = ease(cl((t - tl) / 0.8))
        f = glow_disc(f, 540, 440, 260, np.array([0.95, 0.55, 0.3], np.float32), 0.09 * al)
        f = over(f, logo_frame(210, su if su < 1 else None), 540, 440 + (1 - al) * 14, al, blur=(1 - al) * 9, shadow=0.6)
    f = kin(f, big('AZOVSTAL DAYZ', 104, 'SemiBold', 12), 540, 650, t, tl + 0.4, None, 0.55, sweep=tl + 1.0)
    f = kin(f, T('UKRAINIAN VANILLA+', 40, AMBER, 'oswald', 'Regular', 16), 540, 742, t, tl + 0.75, None, 0.5)
    f = hline(f, 540, 800, 160 * ease(cl((t - tl - 0.9) / 0.5)), 1.0, ORANGE, 3)
    f = kin(f, T('Не змінюємо сутність.', 44, WHITE, 'oswald', 'Light', 3), 540, 862, t, tl + 1.0, None, 0.5)
    f = kin(f, T('Вдосконалюємо виживання.', 44, WHITE, 'oswald', 'Light', 3), 540, 920, t, tl + 1.25, None, 0.5)
    f = kin(f, status_img('СЕРВЕР У РОЗРОБЦІ'), 540, 1000, t, tl + 1.5, None, 0.4)
    f = kin(f, _icon_row('dc', 'discord.gg/c4py8Cm7e'), 540, 1090, t, tl + 1.75, None, 0.45)
    f = kin(f, _icon_row('yt', 'YouTube: @azovdayz'), 540, 1165, t, tl + 1.95, None, 0.45)
    f = brackets(f, 150, 300, 930, 1220, ease(cl((t - tl - 2.2) / 0.8)) * 0.35)
    if T_ACC <= t < T_ACC + 1.2:
        f = over(f, logo_frame(210, cl((t - T_ACC) / 1.0)), 540, 440, 0.5, add=True)
    return f


SCENES = [('hook', 0, T_LIST), ('list', T_LIST, T_NOISE), ('noise', T_NOISE, T_QUIET), ('quiet', T_QUIET, T_Q1), ('q1', T_Q1, T_Q2),
          ('q2', T_Q2, T_Q3), ('q3', T_Q3, T_ATM), ('atm', T_ATM, T_PHIL), ('phil', T_PHIL, T_AZ), ('az', T_AZ, T_PIL),
          ('pil', T_PIL, T_CAND), ('cand', T_CAND, T_FIN), ('fin', T_FIN, DUR + 1)]
FN = {'hook': sc_hook, 'list': sc_list, 'noise': sc_noise, 'quiet': sc_quiet, 'q1': sc_q1, 'q2': sc_q2, 'q3': sc_q3, 'atm': sc_atm,
      'phil': sc_phil, 'az': sc_az, 'pil': sc_pil, 'cand': sc_cand, 'fin': sc_fin}
# transition INTO scene: (kind, duration)
TRANS = {'list': ('whip', 0.42), 'noise': ('zoom', 0.4), 'quiet': ('cut', 0), 'q1': ('leak', 0.5), 'q2': ('whip', 0.42), 'q3': ('whip', 0.42),
         'atm': ('zoom', 0.45), 'phil': ('leak', 0.55), 'az': ('zoom', 0.45), 'pil': ('whip', 0.42), 'cand': ('leak', 0.5), 'fin': ('zoom', 0.5)}


def compose(t):
    idx = [i for i, s in enumerate(SCENES) if s[1] <= t < s[2]][0]
    name, a, b = SCENES[idx]
    # are we inside a transition window (centered on a boundary)?
    for j in (idx, idx + 1):
        if 0 < j < len(SCENES):
            nm = SCENES[j][0]; bt = SCENES[j][1]
            kind, d = TRANS.get(nm, ('cut', 0))
            if d > 0 and bt - d / 2 <= t < bt + d / 2:
                k = (t - (bt - d / 2)) / d
                fa = FN[SCENES[j - 1][0]](t)
                fb = FN[nm](t)
                return trans(kind, fa, fb, k)
    return FN[name](t)


def trans(kind, fa, fb, k):
    e = ease(k)
    if kind == 'whip':
        px = 260 * math.sin(math.pi * k)
        A = np.roll(dblur(fa, px), int(-W * 0.5 * e), axis=1)
        B = np.roll(dblur(fb, px), int(W * 0.5 * (1 - e)), axis=1)
        return A * (1 - e) + B * e
    if kind == 'zoom':
        A = zoomf(fa, 1 + 0.35 * e, 10 * e)
        B = zoomf(fb, 0.8 + 0.2 * e if e < 1 else 1.0, 10 * (1 - e))
        out = A * (1 - e) + B * e
        return out + math.sin(math.pi * k) * 0.12
    if kind == 'leak':
        out = fa * (1 - e) + fb * e
        return leak(out, 0.5 * math.sin(math.pi * k), 0.2 + 0.6 * k)
    return fb if k > 0.5 else fa


ACCENTS[:] = []


def _acc(at, kind):
    ACCENTS.append((round(at, 3), kind))


for nm, (kind, d) in TRANS.items():
    bt = [s[1] for s in SCENES if s[0] == nm][0]
    _acc(bt - d / 2, {'whip': 'whoosh', 'zoom': 'whoosh', 'leak': 'swell', 'cut': 'drop'}[kind])
_acc(0.0, 'boom'); _acc(wt('ідеальний') - 0.06, 'impact'); _acc(wt('одне') - 0.05, 'impact2'); _acc(T_LOGO, 'logo'); _acc(T_ACC, 'final')
for w, _, _ in NOISE_W:
    _acc(wt(w) - 0.05, 'stick')
for sp in _SPR[::2]:
    _acc(sp['t'], 'tick')
_acc(wt('ванільний') - 0.08, 'ok'); _acc(wt('карту') - 0.05, 'soft'); _acc(wt('компас') - 0.08, 'soft'); _acc(wt('gps') - 0.08, 'pop')
_acc(wt('мод', T_Q2) - 0.05, 'strike'); _acc(wt("пов'язками") + 0.3, 'soft'); _acc(wt('нікнейм') + 0.1, 'strike')
for c in ATM_CUTS[1:]:
    _acc(c[0] - 0.05, 'whoosh')
for _, wd in ATM_W:
    _acc(wt(wd) - 0.02, 'impact2')
_acc(wt('найбільше') - 0.05, 'stick'); _acc(wt('а', T_PHIL + 3) - 0.08, 'strike'); _acc(wt('сенс') - 0.08, 'impact')
_acc(wt('azovstal', T_AZ) - 0.1, 'impact'); _acc(wt('vanilla+') - 0.05, 'impact2')
for _, wd, _ in PILLARS:
    _acc(wt(wd, T_PIL) - 0.12, 'soft')
_acc(wt('ідеальним', T_CAND) - 0.1, 'impact')


# ------------------------------------------------------------------ captions
CAP_W = 760
CAP_X = 480
CAP_SIZE = 48
_CF = {}


def _cw(w, col):
    key = (w, col)
    if key not in _CF:
        from gfx import font as _font
        fnt = _font('inter', CAP_SIZE, 'ExtraBold')
        bb = fnt.getbbox(w, stroke_width=5)
        im = Image.new('RGBA', (bb[2] - bb[0] + 24, CAP_SIZE + 40), (0, 0, 0, 0))
        ImageDraw.Draw(im).text((12 - bb[0], 12), w, font=fnt, fill=col + (255,), stroke_width=5, stroke_fill=(0, 0, 0, 255))
        _CF[key] = im
    return _CF[key]


def captions(f, t, y):
    for idx, ch in enumerate(CHUNKS):
        a0 = ch[0][0] - 0.08
        nxt = CHUNKS[idx + 1][0][0] - 0.08 if idx + 1 < len(CHUNKS) else 99
        a1 = min(nxt, ch[-1][1] + 0.55)
        if not (a0 <= t < a1):
            continue
        p = ease(cl((t - a0) / 0.12))
        q = 1 - ease(cl((t - (a1 - 0.12)) / 0.12)) if a1 < nxt - 0.01 else 1.0
        op = p * q
        ims = [_cw(w, WHITE) for _, _, w in ch]
        gap = 12
        tot = sum(im.width - 24 for im in ims) + gap * (len(ims) - 1)
        lines = [list(range(len(ch)))]
        if tot > CAP_W:
            best = None
            for s_ in range(1, len(ch)):
                l1 = sum(ims[i].width - 24 for i in range(s_)) + gap * (s_ - 1)
                l2 = sum(ims[i].width - 24 for i in range(s_, len(ch))) + gap * (len(ch) - s_ - 1)
                m = max(l1, l2)
                if best is None or m < best[0]:
                    best = (m, s_)
            lines = [list(range(best[1])), list(range(best[1], len(ch)))]
        for li, line in enumerate(lines):
            lw = sum(ims[i].width - 24 for i in line) + gap * (len(line) - 1)
            sc = min(1.0, CAP_W / lw)
            x = CAP_X - lw * sc / 2
            yy = y + (li - (len(lines) - 1) / 2) * 64 + (1 - p) * 8
            for i in line:
                wa, wb, w = ch[i]
                col = AMBER if w in HOT else (245, 246, 248)
                im = _cw(w, col)
                ww = (im.width - 24) * sc
                pp = 1 + 0.08 * (1 - eo((t - wa) / 0.15)) if t >= wa else 1.0
                f = over(f, im, x + ww / 2, yy, op * (1.0 if t >= wa - 0.02 else 0.55), scale=sc * pp)
                x += ww + gap * sc
    return f


def frame(i):
    global VIG, GRAIN
    t = i / FPS
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        d = np.sqrt(((xx - W / 2) / (W * 0.62)) ** 2 + ((yy - H / 2) / (H * 0.62)) ** 2)
        VIG = np.clip(1 - 0.6 * np.clip(d - 0.45, 0, 1) ** 1.5, 0, 1)[..., None]
        r = np.random.default_rng(5)
        GRAIN = [r.standard_normal((H // 2, W // 2)).astype(np.float32).repeat(2, 0).repeat(2, 1)[..., None] for _ in range(8)]
    f = compose(t)
    f = np.asarray(f, np.float32)
    f = f * VIG + BLACK * (1 - VIG) * 0.5
    f[1330:1530] *= cache('capgrad', lambda: (1 - 0.4 * np.exp(-((np.arange(1330, 1530, dtype=np.float32) - 1430) / 90) ** 2))[:, None, None])
    f = captions(f, t, CAP_Y)
    f = f + GRAIN[i % 8] * 0.018
    if t < 0.35:
        f = f * ease(t / 0.35)
    if t > DUR - 0.5:
        f = f * (1 - ss(DUR - 0.5, DUR, t)) + BLACK * ss(DUR - 0.5, DUR, t)
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


VIG = None
GRAIN = None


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
    elif sys.argv[1] == 'full':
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
