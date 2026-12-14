# ================================================================== AZOVSTAL ROADMAP — EPISODE 02 (video 16)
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



# ================================================================== EP02: real-footage stage
from shots16 import SHOTS, T_HB, T_LAUNCH
EP2 = f"{WD}/ep02/shots"
PW, PH = 920, 580
PCY = 740
XF = 0.22   # cross-dissolve between shots


def _src_frame(s, t):
    d = f"{EP2}/{s['id']}"
    n = cache(('n', s['id']), lambda: len(os.listdir(d)))
    x = cl((t - s['t0']) * s['sp'] * 30, 0, n - 1.001)
    i = int(x); k = x - i
    def ld(j):
        key = ('sf', s['id'], j)
        if key not in _C:
            _evict('sf')
            _C[key] = Image.open(f"{d}/{j + 1:04d}.jpg").convert('RGB')
        return _C[key]
    a = ld(i)
    if k > 0.05:
        a = Image.blend(a, ld(i + 1), k)
    return a


def _view(s, t):
    u = ease(cl((t - s['t0']) / max(0.3, s['t1'] - s['t0'])))
    (x0, y0, w0), (x1, y1, w1) = s['c0'], s['c1']
    cx, cy, w = x0 + (x1 - x0) * u, y0 + (y1 - y0) * u, w0 + (w1 - w0) * u
    im = _src_frame(s, t)
    w = min(w, im.height * PW / PH * 0.985, im.width * 0.985)
    h = w * PH / PW
    cx = cl(cx, w / 2, im.width - w / 2); cy = cl(cy, h / 2, im.height - h / 2)
    box = (cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2)
    v = im.resize((PW, PH), Image.LANCZOS, box=box)
    if w < 700:
        v = v.filter(ImageFilter.UnsharpMask(1.6, 70, 2))
    a = grade(np.asarray(v, np.float32) / 255, 0.85, 1.12, (0.97, 1.0, 1.03))
    bgk = ('sbg', s['id'], int((t - s['t0']) * 6))
    if bgk not in _C:
        _evict('sbg')
        sm = im.resize((96, 48), Image.BILINEAR).filter(ImageFilter.GaussianBlur(3))
        bw = int(W * 1.0); bg = sm.resize((H * 2, H), Image.BILINEAR).crop((H - W // 2, 0, H + W // 2, H))
        _C[bgk] = grade(np.asarray(bg, np.float32) / 255, 0.4, 1.0)
    return a, _C[bgk]


def shot_at(t):
    cur = [s for s in SHOTS if s['t0'] <= t < s['t1']]
    return cur[0] if cur else SHOTS[-1]


def stage(t, s, cy=PCY, panel_op=1.0, bg_dark=0.5):
    a, bg = _view(s, t)
    f = BLACK * 0.6 + bg * 0.55
    f = dark(f, bg_dark)
    if panel_op > 0:
        f = over(f, panel(a, PW, PH, 16), 540, cy, panel_op, shadow=0.9)
    return f


def footage(t):
    s = shot_at(t)
    f = stage(t, s)
    # dissolve from the previous shot
    i = SHOTS.index(s)
    if i > 0 and t < s['t0'] + XF and s['t0'] not in (T_MENU, T_SET, T_PZ, T_FUT):
        p = SHOTS[i - 1]
        k = ease(cl((t - s['t0']) / XF))
        f = stage(t, p) * (1 - k) + f * k
    if s['t0'] in (T_MENU, T_SET, T_PZ, T_FUT) and t < s['t0'] + 0.3:     # section change: short dip
        k = ease(cl((t - s['t0']) / 0.3)); f = f * k + BLACK * (1 - k)
    if s['tag']:
        f = soft(f, label(s['tag']), 540, PCY + PH / 2 + 46, t, s['t0'] + 0.1, s['t1'] + 0.12, dur=0.25, rise=4, shadow=0.4)
    return f


STATUS = [(T_MENU, T_PZ, 'РЕАЛІЗОВАНО', (120, 196, 140)), (T_PZ, T_FUT, 'ІНТЕГРОВАНО  ·  ТЕСТУВАННЯ', (222, 178, 92)),
          (T_FUT, T_FIN, 'ЗАПЛАНОВАНО', (150, 170, 205))]


def status(f, t):
    for a, b, txt, col in STATUS:
        if a <= t < b:
            im = cache(('st', txt), lambda: _status_img(txt, col))
            f = soft(f, im, 540, 300, t, a + 0.2, b + 0.05, dur=0.35, rise=6, shadow=0.4)
    return f


def _status_img(txt, col):
    tx = text_img(txt, 'inter', 24, 'Bold', 9, col, pad=14)
    can = Image.new('RGBA', (tx.width + 30, tx.height), (0, 0, 0, 0))
    d = ImageDraw.Draw(can)
    r = 7; cy = tx.height // 2
    d.ellipse([10, cy - r, 10 + 2 * r, cy + r], fill=col + (255,))
    can.alpha_composite(tx, (24, 0))
    return can


def sc_hook(t):
    f = footage(t)
    f = fade_in(f, t, 0.0, 0.35)
    f = soft(f, metal_text('DAYZ.', 128, 'oswald', 'SemiBold', 16), 540, 1188, t, 0.25, T_MENU + 0.05, dur=0.45, blur0=12)
    f = soft(f, T('НОВИЙ ПОГЛЯД.', 58, COLD, 'oswald', 'Light', 16), 540, 1292, t, 0.7, T_MENU + 0.05, dur=0.5)
    f = soft(f, overline('AZOVSTAL ROADMAP  ·  EPISODE 02'), 540, 300, t, 0.2, T_MENU + 0.05, dur=0.4, rise=6, shadow=0.4)
    return f


def sc_menu(t):
    f = footage(t)
    f = soft(f, metal_text('ВЛАСНИЙ ІНТЕРФЕЙС', 84, 'oswald', 'SemiBold', 8), 540, 1170, t, T_MENU + 0.35, T_SET + 0.05, dur=0.5)
    return f


ACCS = [('МІНІМАЛІЗМ', wt('стиль') - 0.15, wt('українська') - 0.1), ('УКРАЇНСЬКА ЛОКАЛІЗАЦІЯ', wt('українська') - 0.1, wt('увага') - 0.1),
        ('ЗРУЧНІСТЬ', wt('увага') - 0.1, T_PZ + 0.05)]


def sc_set(t):
    f = footage(t)
    for txt, a, b in ACCS:
        f = soft(f, metal_text(txt, 84 if len(txt) < 14 else 70, 'oswald', 'SemiBold', 8), 540, 1170, t, a, b, dur=0.35, rise=12, blur0=6)
    return f


def sc_pz(t):
    f = footage(t)
    f = soft(f, metal_text('PROJECT ZERO', 96, 'oswald', 'SemiBold', 12), 540, 1160, t, T_PZ + 0.35, T_LAUNCH + 0.1, dur=0.5)
    f = soft(f, T('IN DEVELOPMENT', 30, MUTED, 'inter', 'SemiBold', 14), 540, 1250, t, T_PZ + 0.7, T_LAUNCH + 0.1, dur=0.45, rise=6)
    tb = wt('перший') - 0.1
    f = soft(f, T('ПЕРШИЙ ПОВНОЦІННИЙ', 50, COLD, 'oswald', 'Light', 14), 540, 1135, t, tb, T_FUT + 0.05, dur=0.5, rise=8)
    f = soft(f, metal_text('БЕТА-ЗАПУСК', 104, 'oswald', 'SemiBold', 12), 540, 1225, t, tb + 0.25, T_FUT + 0.05, dur=0.55, blur0=10)
    return f


PLAN = [('НОВИЙ ІНВЕНТАР', wt('інвентар') - 0.25), ('ІГРОВА КАРТА', wt('карта') - 0.25),
        ('ІНТЕРФЕЙС ВИЖИВАННЯ', wt('виживання') - 0.4), ('ЕКРАН СМЕРТІ ТА ВІДРОДЖЕННЯ', wt('екран') - 0.2)]


def sc_fut(t):
    f = footage(t)
    rows = [T(txt, 44, COLD, 'oswald', 'Medium', 6) for txt, _ in PLAN]
    for j, ((txt, a), im) in enumerate(zip(PLAN, rows)):
        y = 1110 + j * 56
        al = ease(cl((t - a) / 0.35)) * (1 - ease(cl((t - (T_FIN - 0.3)) / 0.3)))
        if al > 0.01:
            x0 = 170
            f = bar(f, x0, y - 9, 18, 18, (150, 170, 205), al * 0.9)
            f = over(f, im, x0 + 26 + im.width / 2 - 14, y + (1 - al) * 8, al, shadow=0.6)
    return f


def sc_fin(t):
    s = SHOTS[-1]
    u = (t - T_FIN) / (DUR - T_FIN)
    a, bg = _view(s, t)
    big = Image.fromarray((a * 255).astype(np.uint8)).resize((int(H * PW / PH), H), Image.BILINEAR)
    x0 = (big.width - W) // 2
    f = np.asarray(big.crop((x0, 0, x0 + W, H)).filter(ImageFilter.GaussianBlur(5)), np.float32) / 255
    f = dark(grade(f, 0.5, 1.0), 0.78)
    f = push(f, 1.0 + 0.05 * u)
    f = fade_in(f, t, T_FIN, 0.6)
    t_logo = T_FIN + 0.3
    if t >= t_logo:
        su = cl((t - t_logo) / 1.4)
        al = ease(cl((t - t_logo) / 0.8))
        f = glow_disc(f, 540, 560, 280, np.array([0.78, 0.82, 0.9], np.float32), 0.10 * al)
        f = over(f, logo_frame(260, su if su < 1 else None), 540, 560 + (1 - al) * 14, al, blur=(1 - al) * 9, shadow=0.6)
    f = soft(f, T('AZOVSTAL ROADMAP', 56, COLD, 'oswald', 'Light', 22), 540, 770, t, t_logo + 0.45, None, dur=0.6, rise=10)
    f = soft(f, metal_text('EPISODE 02', 136, 'oswald', 'SemiBold', 16), 540, 890, t, t_logo + 0.7, None, dur=0.7, blur0=12)
    w = 150 * ease(cl((t - t_logo - 1.1) / 0.6))
    f = hline(f, 540, 990, w, 1.0, ACC_RED, 3)
    f = soft(f, T('РОЗРОБКА ТРИВАЄ', 54, COLD, 'oswald', 'Medium', 10), 540, 1062, t, wt('зберігаємо') - 0.2, None, dur=0.55)
    t_dc = seg_start('q9') - 0.1
    if t >= t_dc:
        al = ease(cl((t - t_dc) / 0.5))
        row = cache('dcrow', lambda: _dc_row())
        f = over(f, fit(row, 540, 1160), 540, 1160 + (1 - al) * 8, al, shadow=0.5)
    t_acc = VO_END + 0.1
    if t_acc <= t < t_acc + 1.2:
        f = over(f, logo_frame(260, cl((t - t_acc) / 1.0)), 540, 560, 0.55, add=True)
    return f


def _dc_row():
    b = dc_badge(46)
    tx = text_img('DISCORD — ПОСИЛАННЯ У ПРОФІЛІ', 'inter', 30, 'SemiBold', 5, (214, 218, 224), pad=14)
    can = Image.new('RGBA', (b.width + tx.width + 10, max(b.height, tx.height)), (0, 0, 0, 0))
    can.alpha_composite(b, (0, (can.height - b.height) // 2))
    can.alpha_composite(tx, (b.width - 6, (can.height - tx.height) // 2))
    return can


def _with_status(fn):
    return lambda t: status(fn(t), t)


SCENES = [('hook', 0, T_MENU), ('menu', T_MENU, T_SET), ('set', T_SET, T_PZ), ('pz', T_PZ, T_FUT), ('fut', T_FUT, T_FIN), ('fin', T_FIN, DUR + 1)]
FN = {'hook': sc_hook, 'menu': _with_status(sc_menu), 'set': _with_status(sc_set), 'pz': _with_status(sc_pz), 'fut': _with_status(sc_fut), 'fin': sc_fin}
CAPY = {k: 1385 for k in FN}

# UI interaction moments seen in the recordings (source-time of b0a9) -> click sounds in the mix
UI_SRC = []
ACCENTS[:] = [(0.05, 'impact'), (T_MENU, 'whoosh'), (T_SET, 'whoosh'), (T_PZ, 'whoosh'), (T_FUT, 'whoosh'), (T_FIN + 0.3, 'logo'),
              (T_PZ + 0.35, 'impact'), (wt('перший') - 0.1, 'impact'), (VO_END + 0.1, 'final')] + [(a, 'title') for _, a, _ in ACCS] + [(a, 'soft') for _, a in PLAN] + \
             [(s['t0'], 'cut') for s in SHOTS if s['t0'] not in (0.0, T_MENU, T_SET, T_PZ, T_FUT, T_FIN)]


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
