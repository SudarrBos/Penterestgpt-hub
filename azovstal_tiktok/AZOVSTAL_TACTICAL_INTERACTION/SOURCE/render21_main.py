
# ================================================================== VIDEO 21: AZOVSTAL — TACTICAL INTERACTION (door mechanic showcase)
import json as _json
OUT = f"{WD}/out21"
FR = f"{WD}/ep06/fr"
NSRC = len(os.listdir(FR))
_vo = _json.load(open(f"{WD}/ep06/vo.json"))
WORDS = [(a, b, w) for w, a, b in _vo['words']]
SEGS = _vo['segs']
VO_END = WORDS[-1][1]
DUR = round(VO_END + 0.95, 2)

MRED = (170, 46, 46)
LRED = (226, 96, 88)
MREDF = np.array(MRED, np.float32) / 255
GRAPHF = np.array([20, 22, 26], np.float32) / 255
CARD_W, CARD_H, CARD_Y = 1080, 810, 880
CAP_Y, CAP_X, CAP_W = 1440, 480, 760


def _n(w):
    return w.strip(',.!?—:«»').lower()


def wt(word, after=0.0):
    for a, b, w in WORDS:
        if a >= after and _n(w) == word.lower():
            return a
    raise KeyError(word)


S1, S2, S3, S4, S5, S6 = [s[1] for s in SEGS]
T_PROB = S2 - 0.17
T_SOL = S3 - 0.17
T_RES = S4 - 0.17
T_UNI = S5 - 0.17
T_FIN = S6 - 0.17

# ------------------------------------------------------------------ shots: (out_start, src_start, cx, tag)
_r = (T_UNI - T_RES) / 4
SHOTS = [
    (0.0, 65.85, 640, 'hook'),
    (2.0, 83.30, 660, 'hook'),
    (T_PROB, 34.95, 640, 'prob'),
    (T_PROB + 3.7, 77.40 - (T_SOL - T_PROB - 3.7 - 3.85), 640, 'prob'),
    (T_SOL, 14.75, 660, 'sol'),             # one continuous take — no cuts inside
    (T_RES, 27.35, 650, 'res'),
    (T_RES + _r, 38.55, 640, 'res'),
    (T_RES + 2 * _r, 44.85, 640, 'res'),
    (T_RES + 3 * _r, 50.00, 640, 'res'),
    (T_UNI, 68.80, 660, 'uni'),
    (T_UNI + 2.2, 81.20, 650, 'uni'),       # continuous: yellow warehouse, two doors
    (T_FIN, 85.00, 640, 'fin'),
]
XF = 0.22   # dissolve length between shots


def _shot_at(t):
    i = max(k for k, s in enumerate(SHOTS) if s[0] <= t + 1e-9)
    return i


def _src(i, t):
    s = SHOTS[i]
    sp = 0.45 if s[3] == 'fin' else 1.0
    return s[1] + (t - s[0]) * sp


def srcframe(st):
    idx = int(cl(round(st * 30), 0, NSRC - 1)) + 1
    key = ('sf', idx)
    if key not in _C:
        _evict('sf')
        _C[key] = Image.open(f"{FR}/{idx:05d}.jpg").convert('RGB')
    return _C[key]


def look(a):
    """cinematic grade: gentle contrast, cool shadows, warm highlights, slightly muted colour."""
    a = grade(a, 0.86, 1.10, (1.0, 1.0, 1.0))
    lum = a.mean(-1, keepdims=True)
    a = a + np.clip(lum - 0.55, 0, 1) * np.array([0.06, 0.03, -0.02], np.float32) \
          + np.clip(0.40 - lum, 0, 1) * np.array([-0.03, 0.0, 0.035], np.float32)
    return np.clip(a * 1.07 + 0.01, 0, 1)


def shot_img(i, t):
    s = SHOTS[i]
    im = srcframe(_src(i, t))
    k = cl((t - s[0]) / 4.0)
    z = 1.0 + 0.035 * k                       # slow push-in
    cw = 536 * CARD_W / CARD_H / z
    ch = 536 / z
    cx = cl(s[2], cw / 2, 1280 - cw / 2)
    v = im.resize((CARD_W, CARD_H), Image.BICUBIC, box=(cx - cw / 2, 268 - ch / 2, cx + cw / 2, 268 + ch / 2))
    return look(np.asarray(v, np.float32) / 255)


def bg_img(i, t):
    key = ('bgi', i, int(t * 10))
    if key not in _C:
        _evict('bgi')
        im = srcframe(_src(i, t)).resize((48, 20), Image.BILINEAR).filter(ImageFilter.GaussianBlur(1.5))
        big_ = im.resize((int(H * 48 / 20), H), Image.BILINEAR)
        x0 = (big_.width - W) // 2
        a = np.asarray(big_.crop((x0, 0, x0 + W, H)), np.float32) / 255
        _C[key] = grade(a, 0.5, 1.0) * 0.30 + GRAPHF * 0.70
    return _C[key]


def _rrmask(w, h, r):
    def mk():
        m = Image.new('L', (w * 2, h * 2), 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, w * 2 - 1, h * 2 - 1], r * 2, fill=255)
        return np.asarray(m.resize((w, h), Image.LANCZOS), np.float32)[..., None] / 255
    return cache(('rr', w, h, r), mk)


def footage(t):
    """full frame: blurred bg + footage band (with dissolves between shots)."""
    i = _shot_at(t)
    s0 = SHOTS[i][0]
    a = shot_img(i, t)
    bg = bg_img(i, t)
    if i > 0 and t < s0 + XF and SHOTS[i][3] != 'sol_inner':
        k = ease(cl((t - s0) / XF))
        a = shot_img(i - 1, t) * (1 - k) + a * k
        bg = bg_img(i - 1, t) * (1 - k) + bg * k
    f = bg.copy()
    y0 = CARD_Y - CARD_H // 2
    f[y0 - 14:y0] *= np.linspace(1.0, 0.55, 14, dtype=np.float32)[:, None, None]
    f[y0 + CARD_H:y0 + CARD_H + 14] *= np.linspace(0.55, 1.0, 14, dtype=np.float32)[:, None, None]
    f[y0:y0 + CARD_H] = a
    # hairlines
    f[y0:y0 + 2] = f[y0:y0 + 2] * 0.6 + 0.4
    f[y0 + CARD_H - 2:y0 + CARD_H] = f[y0 + CARD_H - 2:y0 + CARD_H] * 0.6 + 0.4
    return f


# ------------------------------------------------------------------ typography
def big(txt, size=96, var='SemiBold', tr=10, tint=None):
    return metal_text(txt, size, 'oswald', var, tr, tint)


def light(txt, size=46, col=COLD, tr=12):
    return text_img(txt, 'oswald', size, 'Light', tr, col, pad=20)


def ovl(txt, col=MUTED):
    def mk():
        tx = text_img(txt, 'inter', 22, 'SemiBold', 9, col, pad=14)
        can = Image.new('RGBA', (tx.width + 40, tx.height), (0, 0, 0, 0))
        ImageDraw.Draw(can).rectangle([14, tx.height // 2 - 2, 30, tx.height // 2 + 1], fill=MRED + (255,))
        can.alpha_composite(tx, (36, 0))
        return can
    return cache(('ovl21', txt, col), mk)


def sweep_img(im, u):
    if not (0 < u < 1):
        return im
    a = np.asarray(im, np.float32).copy()
    h, w = a.shape[:2]
    xx = np.arange(w, dtype=np.float32)[None, :] + np.arange(h, dtype=np.float32)[:, None] * 0.35
    c = u * (w + h * 0.35 + 200) - 100
    g = np.exp(-((xx - c) / 40) ** 2)
    a[..., :3] = np.clip(a[..., :3] + g[..., None] * 120 * (a[..., 3:] / 255), 0, 255)
    return Image.fromarray(a.astype(np.uint8), 'RGBA')


def kin(f, im, cx, cy, t, t0, t1=None, dur=0.55, sweep=None, shadow=0.7):
    """premium reveal: text rises out of a baseline mask while de-blurring; exit = lift + fade."""
    if t < t0:
        return f
    im = fit(im, cx, cy)
    a = eo(cl((t - t0) / dur))
    e = ss(t1 - 0.3, t1, t) if t1 is not None else 0.0
    if e >= 0.999:
        return f
    if sweep is not None and t >= sweep:
        im = sweep_img(im, (t - sweep) / 0.9)
    off = int((1 - a) * im.height * 0.5)
    if off > 0:
        can = Image.new('RGBA', im.size, (0, 0, 0, 0))
        can.alpha_composite(im.crop((0, 0, im.width, im.height - off)), (0, off))
        im = can
    return over(f, im, cx, cy - e * 16, min(1, a * 1.3) * (1 - e), blur=(1 - a) * 5 + e * 4, shadow=shadow)


def rule(f, cx, y, t, t0, w=220, col=MRED, t1=None):
    if t < t0:
        return f
    k = eo(cl((t - t0) / 0.5)) * (1 - (ss(t1 - 0.3, t1, t) if t1 else 0))
    return hline(f, cx, y, w * k, 1.0, col, 3)


def status_img(txt, col=(214, 110, 96)):
    def mk():
        tx = text_img(txt, 'inter', 22, 'Bold', 8, col, pad=14)
        can = Image.new('RGBA', (tx.width + 30, tx.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(can); cy = tx.height // 2
        d.ellipse([10, cy - 6, 22, cy + 6], fill=col + (255,))
        can.alpha_composite(tx, (24, 0))
        return can
    return cache(('st21', txt, col), mk)


def card_tag(txt):
    def mk():
        tx = text_img(txt, 'inter', 20, 'Bold', 6, (236, 238, 240), pad=12)
        can = Image.new('RGBA', (tx.width + 34, tx.height + 4), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        d.rounded_rectangle([0, 8, can.width - 1, can.height - 9], 8, fill=(14, 15, 18, 190), outline=(255, 255, 255, 50), width=1)
        d.ellipse([13, can.height // 2 - 5, 23, can.height // 2 + 5], fill=MRED + (255,))
        can.alpha_composite(tx, (22, 2))
        return can
    return cache(('ctag', txt), mk)


# ------------------------------------------------------------------ control hint: mouse (RMB) + F key
def mouse_img(rmb):
    def mk():
        S = 4; w, h = 66, 96
        im = Image.new('RGBA', (w * S, h * S), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.rounded_rectangle([3 * S, 3 * S, (w - 3) * S, (h - 3) * S], 30 * S, fill=(18, 20, 24, 230), outline=(236, 238, 240, 255), width=3 * S)
        if rmb > 0:
            col = tuple(int(18 + (c - 18) * rmb) for c in MRED) + (255,)
            d.pieslice([3 * S, 3 * S, (w - 3) * S, 63 * S], 270, 360, fill=col)
            d.rectangle([w * S // 2, 33 * S, (w - 3) * S - 3 * S, 40 * S], fill=col)
            d.rounded_rectangle([3 * S, 3 * S, (w - 3) * S, (h - 3) * S], 30 * S, outline=(236, 238, 240, 255), width=3 * S)
        d.line([w * S // 2, 3 * S, w * S // 2, 40 * S], fill=(236, 238, 240, 255), width=3 * S)
        d.line([3 * S, 40 * S, (w - 3) * S, 40 * S], fill=(236, 238, 240, 255), width=3 * S)
        return padim(im.resize((w, h), Image.LANCZOS), 16)
    return cache(('mouse', round(rmb, 1)), mk)


def key_img(ch, press):
    def mk():
        S = 4; s = 88
        im = Image.new('RGBA', (s * S, (s + 10) * S), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        dy = int(8 * press) * S
        d.rounded_rectangle([0, 10 * S, s * S - 1, (s + 10) * S - 1], 16 * S, fill=(8, 9, 11, 255))
        fill = tuple(int(24 + (c - 24) * press) for c in MRED) + (255,)
        d.rounded_rectangle([0, dy, s * S - 1, s * S - 1 + dy], 16 * S, fill=fill, outline=(236, 238, 240, 255), width=3 * S)
        fnt = font('inter', 46 * S, 'ExtraBold')
        bb = d.textbbox((0, 0), ch, font=fnt)
        d.text(((s * S - (bb[2] - bb[0])) / 2 - bb[0], (s * S - (bb[3] - bb[1])) / 2 - bb[1] + dy), ch, font=fnt, fill=(236, 238, 240, 255))
        return padim(im.resize((s, s + 10), Image.LANCZOS), 16)
    return cache(('key', ch, round(press, 1)), mk)


def controls(f, t, t0, t1, y=1335):
    if t < t0 or t > t1:
        return f
    a = ease(cl((t - t0) / 0.4)) * (1 - ss(t1 - 0.3, t1, t))
    rmb = ease(cl((t - (wt('праву') - 0.1)) / 0.3))
    pr = 0.0
    for tp in (wt('натиснути') + 0.45, T_SOL + 0.75, T_SOL + 5.8, T_SOL + 6.55):
        u = t - tp
        if 0 <= u < 0.35:
            pr = max(pr, math.sin(math.pi * u / 0.35))
    f = over(f, mouse_img(rmb), 330, y, a, shadow=0.5)
    f = over(f, text_img('ПКМ', 'inter', 26, 'Bold', 4, (236, 238, 240), pad=12), 412, y, a)
    f = over(f, text_img('+', 'oswald', 54, 'Light', 0, (168, 174, 183), pad=12), 490, y, a)
    f = over(f, key_img('F', pr), 570, y, a, shadow=0.5)
    f = over(f, text_img('ВЗАЄМОДІЯ', 'inter', 22, 'Bold', 6, (168, 174, 183), pad=12), 715, y, a)
    return f


# ================================================================== section overlays
def overlays(f, t):
    # HOOK
    f = kin(f, ovl('AZOVSTAL DAYZ  ·  ВЛАСНА РОЗРОБКА'), 540, 262, t, 0.15, T_PROB, 0.5)
    f = kin(f, big('ТАКТИЧНА ВЗАЄМОДІЯ', 92, 'SemiBold', 10), 540, 345, t, 0.05, T_PROB, 0.5, sweep=0.6)
    f = kin(f, light('НОВИЙ РІВЕНЬ DAYZ', 44, LRED, 16), 540, 428, t, 0.55, T_PROB, 0.5)
    # PROBLEM
    f = kin(f, light('БІЛЬШЕ НЕ ПОТРІБНО', 46, COLD, 16), 540, 300, t, T_PROB + 0.15, T_SOL, 0.5)
    f = kin(f, big('ОПУСКАТИ ЗБРОЮ', 100, 'SemiBold', 12), 540, 392, t, T_PROB + 0.45, T_SOL, 0.5, sweep=T_PROB + 1.0)
    # SOLUTION
    f = kin(f, light('УТРИМУЙ.', 46, COLD, 16), 540, 300, t, T_SOL + 0.15, T_RES, 0.5)
    f = kin(f, big('ВЗАЄМОДІЙ.', 104, 'SemiBold', 14), 540, 392, t, wt('натиснути') - 0.1, T_RES, 0.5, sweep=wt('натиснути') + 0.4)
    f = controls(f, t, T_SOL + 0.3, T_RES)
    f = kin(f, card_tag('ОДИН ДУБЛЬ  ·  БЕЗ МОНТАЖНИХ СКЛЕЙОК'), 300, CARD_Y - CARD_H // 2 + 40, t, T_SOL + 0.4, T_RES, 0.4, shadow=0.3)
    # RESULTS
    labs = ['РЕАЛЬНИЙ ГЕЙМПЛЕЙ', 'РІЗНІ ТИПИ ДВЕРЕЙ', 'ВЛАСНА РОЗРОБКА', 'ПЛЕЙТЕСТ ПРОЙДЕНО']
    for k, lab in enumerate(labs):
        a = T_RES + k * _r
        b = a + _r if k < 3 else T_UNI
        f = kin(f, text_img(f'0{k + 1} / 04', 'inter', 24, 'Bold', 6, LRED, pad=12), 540, 290, t, a + 0.05, b + 0.1, 0.35)
        f = kin(f, big(lab, 88, 'SemiBold', 10), 540, 375, t, a + 0.05, b + 0.1, 0.4, sweep=a + 0.4 if k == 3 else None)
    f = kin(f, card_tag('ПЛЕЙТЕСТ  ·  РЕАЛЬНИЙ ЗАПИС'), 280, CARD_Y - CARD_H // 2 + 40, t, T_RES + 0.3, T_UNI, 0.4, shadow=0.3)
    # UNIQUE
    f = kin(f, big('НЕ КОНЦЕПТ.', 70, 'Regular', 10), 540, 262, t, T_UNI + 0.25, T_FIN, 0.45)
    f = kin(f, big('НЕ ОБІЦЯНКА.', 70, 'Regular', 10), 540, 340, t, T_UNI + 1.35, T_FIN, 0.45)
    f = kin(f, big('ПРАЦЮЮЧА МЕХАНІКА.', 84, 'SemiBold', 10, (1.0, 0.62, 0.58)), 540, 425, t, T_UNI + 2.5, T_FIN, 0.5, sweep=T_UNI + 3.0)
    f = kin(f, card_tag('ЗА НАШИМИ ДАНИМИ'), 220, CARD_Y - CARD_H // 2 + 40, t, wt('за', T_UNI) , wt('azovstal', T_UNI) + 0.8, 0.35, shadow=0.3)
    return f


def logo_row(kind, txt):
    def mk():
        b = dc_badge(44)
        tx = text_img(txt, 'inter', 32, 'SemiBold', 2, (226, 230, 236), pad=14)
        can = Image.new('RGBA', (b.width + tx.width + 6, max(b.height, tx.height)), (0, 0, 0, 0))
        can.alpha_composite(b, (0, (can.height - b.height) // 2))
        can.alpha_composite(tx, (b.width - 10, (can.height - tx.height) // 2))
        return can
    return cache(('lrow', kind, txt), mk)


def final(f, t):
    if t < T_FIN:
        return f
    u = t - T_FIN
    k = ease(cl(u / 0.7))
    # footage card recedes into a dark, blurred backdrop
    f = f * (1 - 0.72 * k) + GRAPHF * 0.72 * k
    if k > 0.05:
        f = np.asarray(Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(10 * k)), np.float32) / 255
    tl = T_FIN + 0.15
    al = ease(cl((t - tl) / 0.9))
    su = cl((t - tl - 0.3) / 1.3)
    f = glow_disc(f, 540, 520, 260, MREDF, 0.07 * al)
    f = over(f, logo_frame(200, su if su < 1 else None), 540, 520 + (1 - al) * 14, al, blur=(1 - al) * 8, shadow=0.6)
    f = kin(f, big('AZOVSTAL', 132, 'SemiBold', 22), 540, 740, t, wt('azovstal', T_FIN) - 0.05, None, 0.55, sweep=wt('azovstal', T_FIN) + 0.5)
    f = kin(f, light('TACTICAL SURVIVAL', 46, (236, 238, 240), 22), 540, 840, t, wt('зберігаємо') - 0.05, None, 0.5)
    f = kin(f, text_img('VANILLA+  |  UKRAINE', 'oswald', 34, 'Regular', 14, LRED, pad=16), 540, 905, t, wt('зберігаємо') + 0.3, None, 0.5)
    f = rule(f, 540, 955, t, wt('вдосконалюємо') - 0.2, 170)
    f = kin(f, text_img('ПРИЄДНУЙСЯ ДО СПІЛЬНОТИ', 'inter', 30, 'Bold', 8, (236, 238, 240), pad=14), 540, 1020, t, wt('вдосконалюємо'), None, 0.5)
    f = kin(f, logo_row('dc', 'discord.gg/c4py8Cm7e'), 540, 1100, t, wt('вдосконалюємо') + 0.3, None, 0.5)
    f = kin(f, status_img('СЕРВЕР У РОЗРОБЦІ'), 540, 1180, t, wt('вдосконалюємо') + 0.6, None, 0.5)
    return f


# ------------------------------------------------------------------ captions
HOT = {'dayz', 'механіку', 'зброю', 'готовність', 'праву', 'f', 'не', 'опускаючи', 'працює', 'плейтест', 'перший', 'тактичної', 'azovstal',
       'dayz-сервер', 'спеціально'}
CAP_SIZE = 46


BREAKS = {'механіку,', 'вистачало.', 'дверима', 'зброю,', 'готовність.', 'утримувати', 'F.', 'двері,', 'зброю.', 'працює,', 'будівель',
          'сервера.', 'даними,', 'DayZ-сервер,', 'механіку', 'дверима.', 'AZOVSTAL.', 'DayZ.', 'можливості.'}


def _chunks():
    out, cur = [], []
    for a, b, w in WORDS:
        cur.append((a, b, w))
        if w in BREAKS:
            out.append(cur); cur = []
    if cur:
        out.append(cur)
    return out


CHUNKS = _chunks()
_CF = {}


def _cw(w, col):
    key = (w, col)
    if key not in _CF:
        fnt = font('inter', CAP_SIZE, 'ExtraBold')
        bb = fnt.getbbox(w, stroke_width=5)
        im = Image.new('RGBA', (bb[2] - bb[0] + 24, CAP_SIZE + 40), (0, 0, 0, 0))
        ImageDraw.Draw(im).text((12 - bb[0], 12), w, font=fnt, fill=col + (255,), stroke_width=5, stroke_fill=(0, 0, 0, 255))
        _CF[key] = im
    return _CF[key]


def captions(f, t):
    for idx, ch in enumerate(CHUNKS):
        a0 = ch[0][0] - 0.06
        nxt = CHUNKS[idx + 1][0][0] - 0.06 if idx + 1 < len(CHUNKS) else 99
        a1 = min(nxt, ch[-1][1] + 0.5)
        if not (a0 <= t < a1):
            continue
        p = ease(cl((t - a0) / 0.12))
        q = 1 - ease(cl((t - (a1 - 0.12)) / 0.12)) if a1 < nxt - 0.01 else 1.0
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
            yy = CAP_Y + (li - (len(lines) - 1) / 2) * 60 + (1 - p) * 8
            for i in line:
                wa, wb, w = ch[i]
                col = LRED if _n(w) in HOT else (245, 246, 248)
                im = _cw(w, col)
                ww = (im.width - 24) * sc
                f = over(f, im, x + ww / 2, yy, p * q * (1.0 if t >= wa - 0.02 else 0.6), scale=sc)
                x += ww + gap * sc
    return f


ACCENTS[:] = []
for s in SHOTS[1:]:
    ACCENTS.append((s[0], 'cut'))
for tt in (0.05, T_PROB + 0.45, wt('натиснути') - 0.1, T_RES + 0.05, T_UNI + 2.5, wt('azovstal', T_FIN) - 0.05):
    ACCENTS.append((tt, 'hit'))
for k in range(4):
    ACCENTS.append((T_RES + k * _r + 0.05, 'tick'))
ACCENTS.append((T_FIN + 0.15, 'logo'))


VIG = None
GRAIN = None


def frame(i):
    global VIG, GRAIN
    t = i / FPS
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        d = np.sqrt(((xx - W / 2) / (W * 0.62)) ** 2 + ((yy - H / 2) / (H * 0.62)) ** 2)
        VIG = np.clip(1 - 0.55 * np.clip(d - 0.45, 0, 1) ** 1.5, 0, 1)[..., None]
        r = np.random.default_rng(5)
        GRAIN = [r.standard_normal((H // 2, W // 2)).astype(np.float32).repeat(2, 0).repeat(2, 1)[..., None] for _ in range(8)]
    f = footage(t)
    f = overlays(f, t)
    f = final(f, t)
    f = f * VIG + GRAPHF * (1 - VIG) * 0.5
    f = captions(f, t)
    f = f + GRAIN[i % 8] * 0.014
    if t < 0.12:
        f = f * ease(t / 0.12)
    if t > DUR - 0.4:
        k = ss(DUR - 0.4, DUR, t); f = f * (1 - k) + GRAPHF * 0.5 * k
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
        print('done', NF)
