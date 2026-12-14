# ================================================================== AZOVSTAL ROADMAP — EPISODE 01 (video 15)
# Series look: graphite / cold grey / muted white, AZOVSTAL red only as a thin accent.
import land15 as LAND
C14 = f"{WD}/assets/c14"
C15 = f"{WD}/assets/c15"
COLD = (200, 207, 216)
MUTED = (168, 174, 183)
ACC_RED = (196, 44, 56)


def fit(im, cx, cy, extra=1.0):
    sr = SR_TOP if cy < Y_ICONS else SR_LOW
    mw = 2 * min(cx - SL, sr - cx) * extra
    if im.width - 56 > mw > 0:
        k = mw / (im.width - 56)
        src = im
        im = cache(('fit', id(src), int(mw)), lambda: src.resize((max(1, int(src.width * k)), max(1, int(src.height * k))), Image.LANCZOS))
    return im


def soft(f, im, cx, cy, t, t0, t1=None, dur=0.6, rise=18, shadow=0.7, blur0=10):
    """cinematic type reveal: slow fade + de-blur + small rise; symmetric exit."""
    if t < t0:
        return f
    im = fit(im, cx, cy)
    a = ease(cl((t - t0) / dur))
    if t1 is not None:
        a *= 1 - ease(cl((t - (t1 - 0.35)) / 0.35))
    if a <= 0.01:
        return f
    return over(f, im, cx, cy + (1 - a) * rise, a, blur=(1 - a) * blur0, shadow=shadow)


def dark(f, k):
    return f * (1 - k) + BLACK * 0.4 * k


def fade_in(f, t, t0, d=0.6):
    u = t - t0
    if u < d:
        k_ = ease(cl(u / d)); f = f * k_ + BLACK * (1 - k_)
    return f


def hline(f, cx, y, w, a, col=ACC_RED, h=3):
    if w < 2 or a <= 0:
        return f
    return bar(f, cx - w / 2, y - h / 2, w, h, col, a)


# ------------------------------------------------------------------ landscape shots (stylised backdrop, not game footage)
_LB = {}


def land(name, t, pan, rise=0.0, fog_k=1.0):
    if name not in LAND.SHOTS:
        cfg = {'A': dict(seed=11), 'B': dict(seed=23, hz=1000, industry=False, near_y=1260),
               'C': dict(seed=37, hz=1120, ind_scale=1.35, near_y=1400, tint=(0.78, 0.82, 0.88))}[name]
        sd = cfg.pop('seed'); LAND.build(name, sd, **cfg)
    return LAND.render(name, t, pan, rise, fog_k)


def push(f, k):
    """slow camera push-in (centre zoom) on a full frame."""
    if k <= 1.001:
        return f
    w2, h2 = int(W / k), int(H / k)
    x0, y0 = (W - w2) // 2, (H - h2) // 2
    im = Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).crop((x0, y0, x0 + w2, y0 + h2)).resize((W, H), Image.BILINEAR)
    return np.asarray(im, np.float32) / 255


# ------------------------------------------------------------------ real footage: PROJECT ZERO recording + in-game frame from the local test
SEGV = {'A': (f"{C14}/pzA", 451), 'B': (f"{C14}/pzB", 271), 'C': (f"{C14}/pzC", 270)}
VW, VH = 900, 450


def _rr_mask(w, h, r):
    m = Image.new('L', (w * 3, h * 3), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, w * 3 - 1, h * 3 - 1], r * 3, fill=255)
    return m.resize((w, h), Image.LANCZOS)


def _evict(tag):
    old = [k for k in list(_C) if isinstance(k, tuple) and k[0] == tag]
    if len(old) > 8:
        for k in old:
            del _C[k]


def _bg_from(im):
    bg = im.resize((160, 80), Image.BILINEAR).filter(ImageFilter.GaussianBlur(4)).resize((W * 2, W), Image.BILINEAR)
    return np.asarray(bg.crop((W // 2, 0, W // 2 + W, W)).resize((W, H), Image.BILINEAR), np.float32) / 255


def grade(a, sat=0.75, con=1.12, cool=(0.97, 1.0, 1.04)):
    lum = a.mean(-1, keepdims=True)
    a = lum + (a - lum) * sat
    a = (a - 0.5) * con + 0.5
    return np.clip(a * np.array(cool, np.float32), 0, 1)


def vid(seg, sec):
    d, n = SEGV[seg]
    idx = int(cl(sec * 30, 0, n - 1)) + 1
    key = ('v', seg, idx)
    if key not in _C:
        _evict('v')
        im = Image.open(f"{d}/{idx:04d}.jpg").convert('RGB')
        big = grade(np.asarray(im.resize((VW, VH), Image.LANCZOS), np.float32) / 255, 0.85, 1.06)
        _C[key] = (big, grade(_bg_from(im), 0.5, 1.0))
    return _C[key]


GVW, GVH = 900, 348
G0, G1 = 15, 57   # usable in-game frames (24 fps): after the exposure settles


def _gframe(i):
    key = ('g', i)
    if key not in _C:
        _evict('g')
        im = Image.open(f"{C15}/game/{i:04d}.jpg").convert('RGB').crop((90, 175, 1190, 600))
        a = np.asarray(im.resize((GVW, GVH), Image.LANCZOS), np.float32) / 255
        a = a * (0.62 / (a.mean() + 1e-6))                       # even out the phone's exposure drift
        a = grade(a, 0.80, 1.30, (0.95, 1.0, 1.05))
        _C[key] = (a, grade(_bg_from(im), 0.4, 1.0))
    return _C[key]


def game(u):
    """u in [0,1] -> slow-motion playback of the real in-game clip (frame blending)."""
    x = G0 + cl(u) * (G1 - G0)
    i = int(x); k = x - i
    a, bg = _gframe(i)
    if k > 0.01 and i + 1 <= G1:
        b, _ = _gframe(i + 1)
        a = a * (1 - k) + b * k
    return a, bg


def panel(a, w, h, r=18):
    rgba = np.concatenate([a * 255, np.full((h, w, 1), 255, np.float32)], -1)
    m = cache(('pmask', w, h), lambda: np.asarray(_rr_mask(w, h, r), np.float32)[..., None] / 255)
    rgba[..., 3:4] *= m
    im = Image.fromarray(rgba.clip(0, 255).astype(np.uint8), 'RGBA')
    ImageDraw.Draw(im).rounded_rectangle([0, 0, w - 1, h - 1], r, outline=(255, 255, 255, 46), width=2)
    return padim(im, 40)


def zoom_arr(a, k, fx=0.5, fy=0.5):
    if k <= 1.001:
        return a
    h, w = a.shape[:2]
    w2, h2 = int(w / k), int(h / k)
    x0, y0 = int((w - w2) * fx), int((h - h2) * fy)
    im = Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8)).crop((x0, y0, x0 + w2, y0 + h2)).resize((w, h), Image.BILINEAR)
    return np.asarray(im, np.float32) / 255


def label(txt):
    return pill(txt, 22, (14, 16, 20, 215), (214, 218, 224), (255, 255, 255, 40), 'inter', 'SemiBold', 4)


def with_bg(f, bg, k):
    return f * (1 - 0.62 * k) + bg * 0.62 * k * 0.42


# ------------------------------------------------------------------ type
def overline(txt, size=24, col=MUTED):
    def mk():
        tx = text_img(txt, 'inter', size, 'SemiBold', 9, col, pad=14)
        can = Image.new('RGBA', (tx.width + 40, tx.height), (0, 0, 0, 0))
        ImageDraw.Draw(can).rectangle([14, tx.height // 2 - 2, 30, tx.height // 2 + 1], fill=ACC_RED + (255,))
        can.alpha_composite(tx, (36, 0))
        return can
    return cache(('ovl', txt, size, col), mk)


# ================================================================== scenes
def sc_hook(t):
    u = t / T_PRES
    f = land('A', t, -0.35 + 0.35 * u, rise=40 * u)
    f = push(f, 1.0 + 0.05 * u)
    f = fade_in(f, t, 0.0, 1.0)
    f = soft(f, T('ЯКИМ МАЄ БУТИ', 84, COLD, 'oswald', 'Light', 16), 540, 600, t, 0.45, T_PRES + 0.1, dur=0.8)
    f = soft(f, metal_text('DAYZ?', 236, 'oswald', 'Bold', 18), 540, 770, t, seg_start('r1') + 0.55, T_PRES + 0.1, dur=0.7, blur0=14)
    w = 260 * ease(cl((t - seg_start('r1') - 0.9) / 0.8)) * (1 - ss(T_PRES - 0.3, T_PRES, t))
    f = hline(f, 540, 905, w, 0.9)
    return f


def sc_pres(t):
    u = (t - T_PRES) / (T_DIR - T_PRES)
    f = land('C', t, 0.30 - 0.5 * u, rise=-20 + 50 * u)
    f = dark(f, 0.25 * (1 - ss(T_PRES, T_PRES + 1.4, t)) + 0.12)
    f = push(f, 1.03 + 0.04 * u)
    f = fade_in(f, t, T_PRES, 0.45)
    t_logo = T_PRES + 0.3
    if t >= t_logo:
        su = cl((t - t_logo) / 1.3)
        lim = logo_frame(250, su if su < 1 else None)
        a = ease(cl((t - t_logo) / 0.6)) * (1 - ss(T_DIR - 0.35, T_DIR, t))
        f = glow_disc(f, 540, 620, 260, np.array([0.75, 0.8, 0.88], np.float32), 0.10 * a)
        f = over(f, lim, 540, 620 + (1 - a) * 14, a, blur=(1 - a) * 8, shadow=0.6, scale=1.0 + 0.03 * u)
    f = soft(f, metal_text('AZOVSTAL', 128, 'oswald', 'SemiBold', 30), 540, 865, t, seg_start('r2') + 0.05, T_DIR, dur=0.7)
    t_sub = seg_start('r2', 1)
    f = soft(f, T('UKRAINIAN VANILLA+ PROJECT', 30, MUTED, 'inter', 'Medium', 12), 540, 960, t, t_sub, T_DIR, dur=0.6, rise=8)
    w = 120 * ease(cl((t - t_sub - 0.2) / 0.6)) * (1 - ss(T_DIR - 0.35, T_DIR, t))
    f = hline(f, 540, 1012, w, 0.9)
    return f


DIRS = [('01', 'ВЛАСНИЙ ІНТЕРФЕЙС', wt('власний')), ('02', 'ВЛАСНА ЕКОНОМІКА', wt('продумана')),
        ('03', 'УНІКАЛЬНІ МОДИФІКАЦІЇ', wt('унікальні')), ('04', 'ТАКТИЧНИЙ PVP', wt('та', wt('модифікації')))]
T_ALL = seg_start('r5') - 0.25
CUTS = [T_DIR] + [d[2] - 0.12 for d in DIRS[1:]] + [T_ALL]
PANS = [None, (-0.6, -0.2, 'A'), (0.5, 0.15, 'C'), (-0.1, 0.35, 'B')]


def sc_dir(t):
    k = max(i for i in range(len(CUTS)) if t >= CUTS[i])
    if k == 0:   # real interface footage
        tt = t - T_DIR
        big, bg = vid('A', 6.0 + tt * 0.9)
        f = grad_bg(REDF, 1600, 0.0).copy()
        f = with_bg(f, bg, 1.0)
        f = fade_in(f, t, T_DIR, 0.35)
        a = ease(cl(tt / 0.5))
        f = over(f, panel(zoom_arr(big, 1.0 + 0.03 * tt), VW, VH), 540, 640 + 20 * (1 - a), a, shadow=0.9)
        f = soft(f, label('РЕАЛЬНИЙ ЗАПИС  ·  PROJECT ZERO'), 540, 905, t, T_DIR + 0.4, CUTS[1] + 0.05, dur=0.4, rise=6, shadow=0.4)
    elif k <= 3:
        a0, a1, nm = PANS[k]
        u = (t - CUTS[k]) / (CUTS[k + 1] - CUTS[k])
        f = land(nm, t, a0 + (a1 - a0) * u, rise=30 * u)
        f = dark(f, 0.12)
        f = push(f, 1.04 + 0.03 * u)
    else:        # summary list
        u = (t - T_ALL) / (T_PHIL - T_ALL)
        f = land('B', t, -0.2 + 0.25 * u, rise=20 * u)
        f = dark(f, 0.28)
    # cross-dissolve at each cut
    for c in CUTS[1:]:
        if c <= t < c + 0.3:
            f = f * ease(cl((t - c) / 0.3)) + BLACK * (1 - ease(cl((t - c) / 0.3)))
    f = soft(f, overline('НАПРЯМКИ РОЗРОБКИ'), 540, 300, t, T_DIR + 0.15, T_PHIL + 0.05, dur=0.5, rise=6, shadow=0.4)
    if k < 4:
        num, ttl, t0 = DIRS[k]
        t1 = CUTS[k + 1] + 0.05
        cy = 1060 if k == 0 else 760
        f = soft(f, T(f'{num} / 04', 30, ACC_RED, 'inter', 'Bold', 8), 540, cy - 100, t, max(CUTS[k], t0 - 0.15), t1, dur=0.4, rise=8, shadow=0.4)
        f = soft(f, metal_text(ttl, 92 if len(ttl) < 18 else 80, 'oswald', 'SemiBold', 8), 540, cy, t, max(CUTS[k], t0 - 0.1), t1, dur=0.5)
        if k > 0:
            w = 180 * ease(cl((t - t0) / 0.6))
            f = hline(f, 540, cy + 80, w, 0.85, COLD, 2)
    else:
        rows = [(T(num, 30, ACC_RED, 'inter', 'Bold', 6), T(ttl, 58, COLD, 'oswald', 'Medium', 6)) for num, ttl, _ in DIRS]
        bw = max(n.width + m.width for n, m in rows) - 80
        xl = 540 - bw / 2
        for j, (nim, tim) in enumerate(rows):
            y = 580 + j * 108
            tj = T_ALL + 0.08 * j
            a = ease(cl((t - tj) / 0.45)) * (1 - ease(cl((t - (T_PHIL - 0.3)) / 0.35)))
            if a > 0.01:
                f = over(f, nim, xl + nim.width / 2, y + 4 + (1 - a) * 10, a, shadow=0.4)
                f = over(f, tim, xl + nim.width - 40 + tim.width / 2, y + (1 - a) * 10, a, shadow=0.6)
            if j < 3:
                f = hline(f, 540, y + 54, bw * ease(cl((t - tj - 0.15) / 0.6)) * (1 - ss(T_PHIL - 0.3, T_PHIL, t)), 0.18, COLD, 1)
    return f


T_REAL = seg_start('r7') - 0.35


def sc_phil(t):
    if t < T_REAL:
        u = (t - T_PHIL) / (T_REAL - T_PHIL)
        f = land('B', t, 0.35 - 0.3 * u, rise=-10 + 40 * u, fog_k=1.2)
        f = dark(f, 0.1)
        f = push(f, 1.02 + 0.05 * u)
        f = fade_in(f, t, T_PHIL, 0.4)
        f = soft(f, T('БЕЗ ТРЕЙДЕРІВ.', 96, COLD, 'oswald', 'Medium', 10), 540, 650, t, wt('трейдерів') - 0.25, T_REAL + 0.1, dur=0.55)
        f = soft(f, T('БЕЗ ЗАЙВИХ МОДІВ.', 96, COLD, 'oswald', 'Medium', 10), 540, 790, t, wt('зайвих') - 0.2, T_REAL + 0.1, dur=0.55)
    else:
        u = (t - T_REAL) / (T_INT - T_REAL)
        big, bg = game(u)
        f = grad_bg(REDF, 1600, 0.0).copy()
        f = dark(with_bg(f, bg, 1.0), 0.42)
        f = fade_in(f, t, T_REAL, 0.4)
        a = ease(cl((t - T_REAL) / 0.6)) * (1 - ss(T_INT - 0.3, T_INT, t))
        f = over(f, panel(zoom_arr(big, 1.02 + 0.07 * u, 0.55, 0.5), GVW, GVH), 540, 650, a, shadow=0.9)
        f = soft(f, label('РЕАЛЬНИЙ КАДР  ·  ЛОКАЛЬНИЙ ТЕСТ'), 540, 868, t, T_REAL + 0.45, T_INT, dur=0.4, rise=6, shadow=0.4)
        f = soft(f, T('БЕЗ ТРЕЙДЕРІВ.  БЕЗ ЗАЙВИХ МОДІВ.', 40, MUTED, 'oswald', 'Regular', 6), 540, 365, t, T_REAL + 0.1, T_INT, dur=0.5, rise=6, shadow=0.5)
        t_sv = wt('справжнє', T_REAL) - 0.15
        f = soft(f, metal_text('СПРАВЖНЄ', 118, 'oswald', 'SemiBold', 14), 540, 1015, t, t_sv, T_INT, dur=0.6)
        f = soft(f, metal_text('ВИЖИВАННЯ.', 118, 'oswald', 'SemiBold', 14, tint=(1.0, 0.62, 0.62)), 540, 1140, t, t_sv + 0.25, T_INT, dur=0.6)
    return f


T_TTL = seg_start('r9') - 0.2
MONT = [('pz', 'A', 9.0), ('game', None, 0.75), ('pz', 'C', 1.5), ('pz', 'B', 6.0)]


def sc_int(t):
    if t < T_TTL:
        tt = t - T_INT
        n = len(MONT); seg = (T_TTL - T_INT) / n
        k = min(n - 1, int(tt / seg)); v = tt - k * seg
        kind, sg, s0 = MONT[k]
        if kind == 'pz':
            big, bg = vid(sg, s0 + v * 0.6)
            big = grade(big, 0.55, 1.08)
            w_, h_ = VW, VH
        else:
            big, bg = game(s0 + 0.1 * v)
            w_, h_ = GVW, GVH
        f = grad_bg(REDF, 1600, 0.0).copy()
        f = with_bg(f, bg, 0.8)
        if kind == 'game':
            f = dark(f, 0.42)
        f = over(f, panel(zoom_arr(big, 1.05 + 0.08 * v / seg), w_, h_), 540, 680, 1.0, shadow=0.9)
        dip = 1 - ease(cl(v / 0.12)) if k > 0 else 1 - ease(cl(v / 0.3))
        f = f * (1 - dip) + BLACK * dip
        f = soft(f, label('РЕАЛЬНІ МАТЕРІАЛИ РОЗРОБКИ'), 540, 680 + h_ / 2 + 52, t, T_INT + 0.3, T_TTL + 0.1, dur=0.35, rise=4, shadow=0.4)
        return f
    u = (t - T_TTL) / (T_FIN - T_TTL)
    f = land('A', t, 0.4 - 0.25 * u, rise=60 * u, fog_k=1.3)
    f = dark(f, 0.35)
    f = push(f, 1.06 + 0.04 * u)
    f = fade_in(f, t, T_TTL, 0.35)
    f = soft(f, T('AZOVSTAL ROADMAP', 64, COLD, 'oswald', 'Light', 22), 540, 640, t, T_TTL + 0.1, T_FIN + 0.05, dur=0.6, rise=10)
    f = soft(f, metal_text('EPISODE 01', 156, 'oswald', 'SemiBold', 16), 540, 780, t, T_TTL + 0.35, T_FIN + 0.05, dur=0.7, blur0=14)
    # roadmap line: episode 01 lit, the road ahead dim
    lu = ease(cl((t - T_TTL - 0.6) / 1.4)) * (1 - ss(T_FIN - 0.35, T_FIN, t))
    if lu > 0:
        x0, x1, y = 200, 880, 930
        f = bar(f, x0, y - 1, (x1 - x0) * lu, 2, COLD, 0.35)
        for j, x in enumerate([x0, x0 + 227, x0 + 453, x1]):
            if (x - x0) / (x1 - x0) <= lu + 1e-3:
                s = 9 if j == 0 else 6
                col = ACC_RED if j == 0 else (120, 126, 134)
                f = bar(f, x - s, y - s, 2 * s, 2 * s, col, 1.0)
        f = soft(f, T('01', 28, WHITE, 'inter', 'Bold', 4), 200, 985, t, T_TTL + 0.8, T_FIN + 0.05, dur=0.4, rise=4, shadow=0.4)
    return f


def sc_fin(t):
    u = (t - T_FIN) / (DUR - T_FIN)
    f = land('C', t, -0.1 + 0.15 * u, rise=30 * u, fog_k=1.4)
    f = dark(f, 0.62)
    f = fade_in(f, t, T_FIN, 0.7)
    t_logo = T_FIN + 0.35
    if t >= t_logo:
        su = cl((t - t_logo) / 1.4)
        a = ease(cl((t - t_logo) / 0.8))
        lim = logo_frame(300, su if su < 1 else None)
        f = glow_disc(f, 540, 600, 300, np.array([0.78, 0.82, 0.9], np.float32), 0.12 * a)
        f = over(f, lim, 540, 600 + (1 - a) * 16, a, blur=(1 - a) * 10, shadow=0.6, scale=1.0 + 0.025 * u)
    f = soft(f, metal_text('AZOVSTAL', 96, 'oswald', 'SemiBold', 28), 540, 830, t, t_logo + 0.35, None, dur=0.7)
    t_cta = seg_start('r10') + 0.1
    f = soft(f, T('ПРИЄДНУЙСЯ ДО СПІЛЬНОТИ', 62, COLD, 'oswald', 'Medium', 8), 540, 990, t, t_cta, None, dur=0.55)
    t_dc = wt('discord-спільноти') - 0.2
    if t >= t_dc:
        a = ease(cl((t - t_dc) / 0.5))
        row = cache('dcrow', lambda: _dc_row())
        f = over(f, fit(row, 540, 1100), 540, 1100 + (1 - a) * 8, a, shadow=0.5)
    # final brand accent: brief light sweep across the logo
    t_acc = VO_END + 0.25
    if t_acc <= t < t_acc + 1.2:
        lim = logo_frame(int(300 * (1.0 + 0.025 * u)), cl((t - t_acc) / 1.0))
        f = over(f, lim, 540, 600, 0.55, add=True)
    return f


def _dc_row():
    b = dc_badge(46)
    tx = text_img('DISCORD — ПОСИЛАННЯ У ПРОФІЛІ', 'inter', 30, 'SemiBold', 5, (214, 218, 224), pad=14)
    can = Image.new('RGBA', (b.width + tx.width + 10, max(b.height, tx.height)), (0, 0, 0, 0))
    can.alpha_composite(b, (0, (can.height - b.height) // 2))
    can.alpha_composite(tx, (b.width - 6, (can.height - tx.height) // 2))
    return can


SCENES = [('hook', 0, T_PRES), ('pres', T_PRES, T_DIR), ('dir', T_DIR, T_PHIL), ('phil', T_PHIL, T_INT), ('int', T_INT, T_FIN), ('fin', T_FIN, DUR + 1)]
FN = {'hook': sc_hook, 'pres': sc_pres, 'dir': sc_dir, 'phil': sc_phil, 'int': sc_int, 'fin': sc_fin}
CAPY = {'hook': 1385, 'pres': 1385, 'dir': 1385, 'phil': 1385, 'int': 1385, 'fin': 1385}

# sound accents (read by audio15)
ACCENTS[:] = [(0.05, 'boom'), (seg_start('r1') + 0.55, 'impact'), (T_PRES + 0.3, 'logo'), (seg_start('r2', 1), 'soft'),
              (T_DIR, 'whoosh')] + [(d[2] - 0.12, 'title') for d in DIRS[1:]] + [(T_ALL, 'whoosh'), (T_PHIL, 'whoosh'),
              (wt('трейдерів') - 0.25, 'title'), (wt('зайвих') - 0.2, 'title'), (T_REAL, 'whoosh'), (wt('справжнє', T_REAL) - 0.15, 'impact')] + \
             [(T_INT + k * (T_TTL - T_INT) / len(MONT), 'cut') for k in range(len(MONT))] + \
             [(T_TTL + 0.35, 'impact'), (T_FIN + 0.35, 'logo'), (seg_start('r10') + 0.1, 'soft'), (VO_END + 0.25, 'final')]


# ------------------------------------------------------------------ captions: restrained, word-synced, max two lines
CAP_W = 820
CAP_SIZE = 46


def _cw(w, col):
    return text_img(w, 'inter', CAP_SIZE, 'SemiBold', 1, col, pad=12)


def captions(f, t, y):
    for idx, ch in enumerate(CHUNKS):
        a0 = ch[0][0] - 0.08
        nxt = CHUNKS[idx + 1][0][0] - 0.08 if idx + 1 < len(CHUNKS) else 99
        a1 = min(nxt, ch[-1][1] + 0.55)
        if not (a0 <= t < a1):
            continue
        p = ease(cl((t - a0) / 0.14))
        q = 1 - ease(cl((t - (a1 - 0.12)) / 0.12)) if a1 < nxt - 0.01 else 1.0
        op = p * q
        ims = [_cw(w, WHITE) for _, _, w in ch]
        gap = 13
        tot = sum(im.width - 24 for im in ims) + gap * (len(ims) - 1)
        # wrap into two lines when needed
        lines = [list(range(len(ch)))]
        if tot > CAP_W:
            best = None
            for s in range(1, len(ch)):
                l1 = sum(ims[i].width - 24 for i in range(s)) + gap * (s - 1)
                l2 = sum(ims[i].width - 24 for i in range(s, len(ch))) + gap * (len(ch) - s - 1)
                m = max(l1, l2)
                if best is None or m < best[0]:
                    best = (m, s)
            lines = [list(range(best[1])), list(range(best[1], len(ch)))]
        for li, line in enumerate(lines):
            lw = sum(ims[i].width - 24 for i in line) + gap * (len(line) - 1)
            sc = min(1.0, CAP_W / lw)
            x = 540 - lw * sc / 2
            yy = y + (li - (len(lines) - 1) / 2) * 62 + (1 - p) * 8
            for i in line:
                wa, wb, w = ch[i]
                spoken = t >= wa
                hot = w in HOT
                col = (232, 236, 240) if not hot else (226, 86, 96)
                im = _cw(w, col)
                ww = (im.width - 24) * sc
                f = over(f, im, x + ww / 2, yy, op * (1.0 if spoken else 0.42), scale=sc, shadow=0.85)
                x += ww + gap * sc
    return f


FLASH = []


def frame(i):
    global VIG, GRAIN
    t = i / FPS
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        d = np.sqrt(((xx - W / 2) / (W * 0.62)) ** 2 + ((yy - H / 2) / (H * 0.62)) ** 2)
        VIG = np.clip(1 - 0.65 * np.clip(d - 0.42, 0, 1) ** 1.5, 0, 1)[..., None]
        r = np.random.default_rng(5)
        GRAIN = [r.standard_normal((H // 2, W // 2)).astype(np.float32).repeat(2, 0).repeat(2, 1)[..., None] for _ in range(8)]
    name = [s for s in SCENES if s[1] <= t < s[2]][0][0]
    f = FN[name](t)
    f = f * VIG + BLACK * (1 - VIG) * 0.5
    # caption backing: soft dark gradient in the lower third so subtitles always read
    f[1250:1520] *= cache('capgrad', lambda: (1 - 0.35 * np.exp(-((np.arange(1250, 1520, dtype=np.float32) - 1385) / 110) ** 2))[:, None, None])
    f = captions(f, t, CAPY[name])
    f = f + GRAIN[i % 8] * 0.016
    if t > DUR - 0.6:
        f = f * (1 - ss(DUR - 0.6, DUR, t)) + BLACK * ss(DUR - 0.6, DUR, t)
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
