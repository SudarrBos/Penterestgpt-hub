
# ================================================================== VIDEO 18: «Ідеальний сервер DayZ» — real-footage band + kinetic typography
from shots18 import SHOTS
EP4 = f"{WD}/ep04/shots"
PW, PH = 1080, 600
PCY = 760
XF = 0.18
ORANGE = (222, 90, 14)
AMBER = (255, 184, 40)
ORF = np.array(ORANGE, np.float32) / 255
GREY = (150, 156, 164)
SECT = (T_LIST, T_NOISE, T_QUIET, T_Q1, T_ATM, T_PHIL, T_AZ, T_PIL, T_CAND, T_FIN)
GLITCH_AT = (T_NOISE, T_QUIET, T_Q1, T_AZ, T_PIL)


def overline(txt, size=24, col=MUTED):
    def mk():
        tx = text_img(txt, 'inter', size, 'SemiBold', 9, col, pad=14)
        can = Image.new('RGBA', (tx.width + 40, tx.height), (0, 0, 0, 0))
        ImageDraw.Draw(can).rectangle([14, tx.height // 2 - 2, 30, tx.height // 2 + 1], fill=ORANGE + (255,))
        can.alpha_composite(tx, (36, 0))
        return can
    return cache(('ovl', txt, size, col), mk)


def _src_frame(s, t):
    d = f"{EP4}/{s['id']}"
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


def _view(s, t, pw=PW, ph=PH, hot=0.0):
    u = ease(cl((t - s['t0']) / max(0.3, s['t1'] - s['t0'])))
    (x0, y0, w0), (x1, y1, w1) = s['c0'], s['c1']
    cx, cy, w = x0 + (x1 - x0) * u, y0 + (y1 - y0) * u, w0 + (w1 - w0) * u
    im = _src_frame(s, t)
    w = min(w, im.height * pw / ph * 0.985, im.width * 0.985)
    h = w * ph / pw
    cx = cl(cx, w / 2, im.width - w / 2); cy = cl(cy, h / 2, im.height - h / 2)
    v = im.resize((pw, ph), Image.LANCZOS, box=(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2))
    if w < 760:
        v = v.filter(ImageFilter.UnsharpMask(1.6, 70, 2))
    # cinematic teal/amber grade; 'hot' = oversaturated noisy look of the overloaded section
    a = grade(np.asarray(v, np.float32) / 255, 0.78 + 0.5 * hot, 1.16 + 0.1 * hot, (1.0 + 0.04 * hot, 0.99, 1.03 - 0.06 * hot))
    lum = a.mean(-1, keepdims=True)
    a = np.clip(a + (lum - 0.5) * 0.0 + np.where(lum > 0.55, 1, 0) * np.array([0.025, 0.012, -0.01], np.float32) - np.where(lum < 0.35, 1, 0) * np.array([0.012, 0.0, -0.012], np.float32), 0, 1)
    bgk = ('sbg', s['id'], int((t - s['t0']) * 6))
    if bgk not in _C:
        _evict('sbg')
        sm = im.resize((96, 48), Image.BILINEAR).filter(ImageFilter.GaussianBlur(3))
        bg = sm.resize((H * 2, H), Image.BILINEAR).crop((H - W // 2, 0, H + W // 2, H))
        _C[bgk] = grade(np.asarray(bg, np.float32) / 255, 0.35, 1.0)
    return a, _C[bgk]


def shot_at(t):
    cur = [s for s in SHOTS if s['t0'] <= t < s['t1']]
    return cur[0] if cur else SHOTS[-1]


def _hot(t):
    return ss(T_NOISE, T_NOISE + 1.0, t) * (1 - ss(T_QUIET - 0.1, T_QUIET + 0.5, t))


def _band(t, s):
    a, bg = _view(s, t, hot=_hot(t))
    if s['mode'] == 'tri':
        # «одне й те саме»: the same frame repeated three times
        k = ease(cl((t - s['t0']) / 0.45))
        tw = int(PW / 3) - 8
        tile, _ = _view(s, t, tw, PH)
        out = a * (1 - k) * 0.6 + BLACK * 0.5
        for j in range(3):
            x0 = j * (tw + 12)
            out[:, x0:x0 + tw] = out[:, x0:x0 + tw] * (1 - k) + tile * k
        a = out
    return a, bg


def stage(t, s):
    a, bg = _band(t, s)
    f = dark(BLACK * 0.6 + bg * 0.5, 0.62)
    y0 = int(PCY - PH / 2)
    f = f.copy()
    f[y0:y0 + PH] = a
    fe = cache('feather', lambda: np.clip(np.minimum(np.arange(PH), PH - 1 - np.arange(PH)) / 26.0, 0, 1).astype(np.float32)[:, None, None])
    f[y0:y0 + PH] = f[y0:y0 + PH] * (0.55 + 0.45 * fe)
    f = bar(f, 0, y0 - 2, W, 1, (255, 255, 255), 0.16)
    f = bar(f, 0, y0 + PH + 1, W, 1, (255, 255, 255), 0.16)
    return f


def glitch(f, t, t0, d=0.22, amt=1.0):
    u = (t - t0) / d
    if not (0 <= u < 1):
        return f
    k = math.sin(math.pi * u) * amt
    r = np.random.default_rng(int(t * 1000))
    y0 = int(PCY - PH / 2)
    g = f[y0:y0 + PH].copy()
    for _ in range(int(10 * k) + 2):
        a = r.integers(0, PH - 8); h = r.integers(4, 40)
        g[a:a + h] = np.roll(g[a:a + h], int(r.integers(-90, 90) * k), axis=1)
    g[..., 0] = np.roll(g[..., 0], int(8 * k), axis=1)
    g = g + r.standard_normal((PH // 4, W // 4)).astype(np.float32).repeat(4, 0).repeat(4, 1)[..., None] * 0.10 * k
    f = f.copy(); f[y0:y0 + PH] = g
    return f


def footage(t):
    s = shot_at(t)
    f = stage(t, s)
    i = SHOTS.index(s)
    if i > 0 and t < s['t0'] + XF and s['t0'] not in GLITCH_AT:
        p = SHOTS[i - 1]
        k = ease(cl((t - s['t0']) / XF))
        f = stage(t, p) * (1 - k) + f * k
    for a in GLITCH_AT:
        f = glitch(f, t, a - 0.08)
    # overload: continuous small glitches growing until the quiet
    h = _hot(t) * ss(T_NOISE, T_QUIET, t)
    if h > 0.05 and int(t * 30) % 7 in (0, 3):
        f = glitch(f, (int(t * 30)) / 30, (int(t * 30)) / 30 - 0.11, 0.22, 0.6 * h)
    if s['tag']:
        f = soft(f, label(s['tag']), 540, PCY - PH / 2 - 42, t, s['t0'] + 0.1, s['t1'] + 0.12, dur=0.25, rise=4, shadow=0.4)
    return f


# ------------------------------------------------------------------ typography pieces
def big(txt, size=84, var='SemiBold', tr=10):
    return metal_text(txt, size, 'oswald', var, tr)


def chip(txt, size=34, border=ORANGE, col=WHITE, fill=(14, 15, 18, 225)):
    def mk():
        tx = text_img(txt, 'oswald', size, 'SemiBold', 5, col, pad=14)
        can = Image.new('RGBA', (tx.width + 34, tx.height + 6), (0, 0, 0, 0))
        d = ImageDraw.Draw(can)
        d.rectangle([4, 10, can.width - 5, can.height - 11], fill=fill, outline=border + (255,), width=3)
        can.alpha_composite(tx, (17, 3))
        return padim(can, 20)
    return cache(('chip', txt, size, border, col), mk)


def rot(im, deg):
    return cache(('rot', id(im), deg), lambda: im.rotate(deg, Image.BICUBIC, expand=True))


# NOISE: stickers slam in on the spoken word, then fall away in the silence
STK = []
_pos = [(330, 560, -5), (760, 650, 4), (300, 820, 3), (720, 930, -4), (520, 735, -2)]
_ech = [[(700, 520, 6, 22)], [(360, 690, -7, 22), (820, 980, 5, 20)], [(560, 600, 8, 20), (210, 980, -6, 20)],
        [(830, 790, -3, 22), (420, 1000, 6, 20), (260, 640, 4, 18)], [(640, 880, -8, 20), (850, 560, 7, 18), (200, 740, -3, 18)]]
for (txt, wd), (x, y, dg), ech in zip([('СОТНІ ВИДІВ ЗБРОЇ', 'сотні'), ('ТРЕЙДЕРИ', 'трейдери'), ('ГРУПИ', 'групи'), ('МІТКИ', 'мітки'),
                                        ('ІНТЕРАКТИВНІ КАРТИ', 'інтерактивні')], _pos, _ech):
    a = wt(wd) - 0.05
    STK.append((txt, 46, x, y, dg, a))
    for j, (ex, ey, eg, es) in enumerate(ech):
        STK.append(('+ МОД', es + 6, ex, ey, eg, a + 0.18 + 0.12 * j))


def stickers(f, t):
    if t < T_NOISE or t > T_QUIET + 1.2:
        return f
    fall = ease(cl((t - T_QUIET) / 0.9))
    for k, (txt, sz, x, y, dg, a) in enumerate(STK):
        if t < a:
            continue
        im = rot(chip(txt, sz, ORANGE if sz > 40 else (120, 124, 130), WHITE if sz > 40 else (205, 208, 212)), dg)
        u = t - a
        sc = 1 + 0.5 * (1 - eo(u / 0.16))
        op = min(1, u / 0.06) * (1 - fall)
        yy = y + fall * (220 + 60 * (k % 3))
        f = over(f, im, x, yy, op, scale=sc, blur=fall * 8, shadow=0.7)
    return f


def strike_row(txt, size, col, struck_k, icon):
    """a row of text with an icon; struck_k draws a strike line over the text (0..1)."""
    tx = text_img(txt, 'oswald', size, 'SemiBold', 5, col, pad=14)
    ic = 44
    can = Image.new('RGBA', (tx.width + ic + 20, max(tx.height, ic + 20)), (0, 0, 0, 0))
    d = ImageDraw.Draw(can)
    cy = can.height // 2
    if icon == 'ok':
        d.ellipse([6, cy - ic // 2, 6 + ic, cy + ic // 2], fill=ORANGE + (255,))
        d.line([(17, cy + 1), (26, cy + 10), (41, cy - 9)], fill=(255, 255, 255, 255), width=6, joint='curve')
    else:
        d.ellipse([6, cy - ic // 2, 6 + ic, cy + ic // 2], outline=(150, 156, 164, 255), width=4)
        d.line([(19, cy - 11), (41, cy + 11)], fill=(170, 176, 184, 255), width=5)
        d.line([(19, cy + 11), (41, cy - 11)], fill=(170, 176, 184, 255), width=5)
    can.alpha_composite(tx, (ic + 18, cy - tx.height // 2))
    if struck_k > 0:
        x0 = ic + 30; x1 = x0 + (tx.width - 28) * struck_k
        d.line([(x0, cy + 2), (x1, cy + 2)], fill=(200, 40, 52, 255), width=5)
    return can


QS = [  # (t0, t1, vanilla text, vanilla word, mod text, mod word, strike word)
    (T_Q1, T_Q2, 'ВАНІЛЬНИЙ АРСЕНАЛ', ('ванільний', 0), 'ДЕСЯТКИ НОВИХ АВТОМАТІВ', ('десятки', 0), ('ванільний', 0.5)),
    (T_Q2, T_Q3, 'КАРТА  ·  КОМПАС', ('карту', 0), 'GPS ТА МОД, ЩО ПОКАЗУЄ ВСЕ', ('мод', 0), ('тебе', 0)),
    (T_Q3, T_ATM, "ОДЯГ  ·  ПОВ'ЯЗКИ", ('одягом', 0), 'НІКНЕЙМ НАД ГОЛОВОЮ', ('висить', 0), ('нікнейм', 0.25)),
]


def questions(f, t):
    for t0, t1, vt, (vw, vo), mt, (mw, mo), (sw, so) in QS:
        if not (t0 <= t < t1 + 0.4):
            continue
        out = 1 - ss(t1 - 0.3, t1 + 0.05, t)
        ta = wt(vw, t0) + vo - 0.1
        tm = wt(mw, t0) + mo - 0.1
        tsk = wt(sw, t0) + so
        sk = ease(cl((t - tsk) / 0.35))
        key = ('qrow', mt, round(sk, 2))
        mrow = cache(key, lambda: strike_row(mt, 42, (178, 183, 190), sk, 'no'))
        if t >= tm:
            u = ease(cl((t - tm) / 0.35))
            f = over(f, fit(mrow, 540, 1250), 540, 1250 + (1 - u) * 10, u * out * (1 - 0.45 * sk), shadow=0.7)
        vrow = cache(('vrow', vt), lambda: strike_row(vt, 54, WHITE, 0, 'ok'))
        if t >= ta:
            u = ease(cl((t - ta) / 0.35))
            sc = 1 + 0.25 * (1 - eo((t - ta) / 0.22))
            f = over(f, fit(vrow, 540, 1160), 540, 1160, u * out, scale=sc, shadow=0.75)
    return f


# ------------------------------------------------------------------ scenes
def sc_hook(t):
    f = footage(t)
    f = fade_in(f, t, 0.0, 0.6)
    f = soft(f, overline('AZOVSTAL DAYZ  ·  UKRAINIAN VANILLA+'), 540, 300, t, 0.3, T_LIST + 0.05, dur=0.5, rise=6, shadow=0.4)
    f = soft(f, big('ІДЕАЛЬНИЙ СЕРВЕР', 96, 'SemiBold', 10), 540, 1190, t, wt('ідеальний') - 0.1, T_LIST + 0.05, dur=0.55, blur0=12)
    return f


def sc_list(t):
    f = footage(t)
    f = soft(f, big('ОДНЕ Й ТЕ САМЕ', 80, 'SemiBold', 10), 540, 1190, t, wt('одне') - 0.15, T_NOISE + 0.05, dur=0.4, blur0=10)
    return f


def sc_noise(t):
    f = footage(t)
    f = stickers(f, t)
    return f


def sc_quiet(t):
    f = footage(t)
    f = stickers(f, t)
    f = soft(f, big('ЧИ ЦЕ СПРАВДІ ПОТРІБНО?', 74, 'SemiBold', 8), 540, 1190, t, wt('справді') - 0.15, T_Q1 + 0.05, dur=0.6, blur0=12)
    return f


def sc_q(t):
    f = footage(t)
    f = soft(f, overline('НАВІЩО?'), 540, 300, t, T_Q1 + 0.2, T_ATM + 0.05, dur=0.4, rise=6, shadow=0.4)
    f = questions(f, t)
    return f


ATM_W = [('ЦІННІСТЬ', 'цінність'), ('НЕБЕЗПЕКА', 'небезпечною'), ('НАСЛІДКИ', 'наслідки')]


def sc_atm(t):
    f = footage(t)
    t_cv = wt('цінність') - 0.2
    f = soft(f, big('СПРАВЖНЯ АТМОСФЕРА', 78, 'SemiBold', 9), 540, 1190, t, wt('атмосферу') - 0.15, t_cv, dur=0.5, blur0=12)
    for k, (txt, wd) in enumerate(ATM_W):
        a = wt(wd) - 0.05
        y = 1105 + k * 84
        f = title(f, big(txt, 62, 'SemiBold', 12), 540, y, t, a, T_PHIL + 0.05, mode='slam', shadow=0.75)
        w = 46 * ease(cl((t - a - 0.1) / 0.3)) * (1 - ss(T_PHIL - 0.3, T_PHIL, t))
        f = hline(f, 540 - 230, y, w, 1.0, ORANGE, 4)
        f = hline(f, 540 + 230, y, w, 1.0, ORANGE, 4)
    return f


def sc_phil(t):
    f = footage(t)
    ta = wt('найбільше') - 0.15
    tb = wt('а', T_PHIL + 3) - 0.1
    sk = ease(cl((t - tb) / 0.4))
    row = cache(('phrow', round(sk, 2)), lambda: strike_row('НЕ КІЛЬКІСТЬ МОДІВ', 54, (190, 195, 202), sk, 'no'))
    if t >= ta:
        u = ease(cl((t - ta) / 0.4)) * (1 - ss(T_AZ - 0.3, T_AZ, t))
        f = over(f, fit(row, 540, 1150), 540, 1150, u * (1 - 0.4 * sk), shadow=0.7)
    f = soft(f, big('А СЕНС КОЖНОЇ МОДИФІКАЦІЇ', 62, 'SemiBold', 6), 540, 1245, t, wt('кожна', T_PHIL + 4) - 0.1, T_AZ + 0.05, dur=0.5, blur0=10)
    return f


def sc_az(t):
    f = footage(t)
    ta = wt('azovstal', T_AZ) - 0.12
    f = soft(f, T('ЗА ЦІЄЮ ФІЛОСОФІЄЮ МИ СТВОРЮЄМО', 34, COLD, 'oswald', 'Light', 10), 540, 1120, t, T_AZ + 0.3, T_PIL + 0.05, dur=0.5, rise=8)
    f = title(f, big('AZOVSTAL', 150, 'SemiBold', 18), 540, 1215, t, ta, T_PIL + 0.05, mode='slam', shadow=0.8)
    w = 220 * ease(cl((t - ta - 0.2) / 0.5)) * (1 - ss(T_PIL - 0.3, T_PIL, t))
    f = hline(f, 540, 1292, w, 1.0, ORANGE, 4)
    return f


PIL = [('БЕЗ ТРЕЙДЕРІВ', 'трейдерів', 275, 1170), ('ВЛАСНА ЕКОНОМІКА', 'економікою', 680, 1170),
       ('МЕХАНІКИ ВИЖИВАННЯ', 'механіками', 275, 1255), ('ТАКТИЧНИЙ PvP', 'тактичним', 680, 1255)]


def badge(f, t, a, b=None):
    im = cache('stbadge', lambda: _status_img('СЕРВЕР У РОЗРОБЦІ', (240, 150, 70)))
    return soft(f, im, 540, 300, t, a, b, dur=0.35, rise=6, shadow=0.45)


def _status_img(txt, col):
    tx = text_img(txt, 'inter', 24, 'Bold', 9, col, pad=14)
    can = Image.new('RGBA', (tx.width + 30, tx.height), (0, 0, 0, 0))
    d = ImageDraw.Draw(can)
    r = 7; cy = tx.height // 2
    d.ellipse([10, cy - r, 10 + 2 * r, cy + r], fill=col + (255,))
    can.alpha_composite(tx, (24, 0))
    return can


def sc_pil(t):
    f = footage(t)
    f = badge(f, t, T_PIL + 0.15, T_CAND + 0.05)
    f = soft(f, T('UKRAINIAN VANILLA+  ·  КОНЦЕПЦІЯ ПРОЄКТУ', 26, MUTED, 'inter', 'SemiBold', 10), 540, 1095, t, wt('vanilla+') - 0.1, T_CAND + 0.05, dur=0.4, rise=6)
    for txt, wd, x, y in PIL:
        a = wt(wd, T_PIL) - 0.1
        im = chip(txt, 30)
        f = title(f, fit(im, x, y, 1.0), x, y, t, a, T_CAND + 0.05, mode='pop', shadow=0.7)
    return f


def sc_cand(t):
    f = footage(t)
    f = badge(f, t, T_CAND - 0.4, T_FIN + 0.05)
    f = soft(f, T('ЯКЩО ТИ ШУКАЄШ САМЕ ТАКИЙ DAYZ', 34, COLD, 'oswald', 'Light', 10), 540, 1120, t, T_CAND + 0.3, T_FIN + 0.05, dur=0.5, rise=8)
    f = soft(f, big('ІДЕАЛЬНИЙ КАНДИДАТ', 86, 'SemiBold', 10), 540, 1210, t, wt('ідеальним', T_CAND) - 0.15, T_FIN + 0.05, dur=0.5, blur0=12)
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


def sc_fin(t):
    s = SHOTS[-1]
    u = (t - T_FIN) / (DUR - T_FIN)
    a, bg = _view(s, t)
    bigim = Image.fromarray((a * 255).astype(np.uint8)).resize((int(H * PW / PH), H), Image.BILINEAR)
    x0 = (bigim.width - W) // 2
    f = np.asarray(bigim.crop((x0, 0, x0 + W, H)).filter(ImageFilter.GaussianBlur(5)), np.float32) / 255
    f = dark(grade(f, 0.45, 1.0), 0.76)
    f = push(f, 1.0 + 0.05 * u)
    f = fade_in(f, t, T_FIN, 0.6)
    tl = T_LOGO
    if t >= tl:
        su = cl((t - tl) / 1.4)
        al = ease(cl((t - tl) / 0.8))
        f = glow_disc(f, 540, 440, 240, np.array([0.95, 0.6, 0.35], np.float32), 0.08 * al)
        f = over(f, logo_frame(210, su if su < 1 else None), 540, 440 + (1 - al) * 14, al, blur=(1 - al) * 9, shadow=0.6)
    f = soft(f, big('AZOVSTAL DAYZ', 104, 'SemiBold', 12), 540, 650, t, tl + 0.4, None, dur=0.6, blur0=12)
    f = soft(f, T('UKRAINIAN VANILLA+', 40, AMBER, 'oswald', 'Regular', 16), 540, 742, t, tl + 0.75, None, dur=0.5, rise=8)
    f = hline(f, 540, 800, 160 * ease(cl((t - tl - 0.9) / 0.5)), 1.0, ORANGE, 3)
    f = soft(f, T('Не змінюємо сутність.', 42, WHITE, 'oswald', 'Light', 3), 540, 862, t, tl + 1.0, None, dur=0.5, rise=6)
    f = soft(f, T('Вдосконалюємо виживання.', 42, WHITE, 'oswald', 'Light', 3), 540, 918, t, tl + 1.25, None, dur=0.5, rise=6)
    f = soft(f, cache('stbadge', lambda: _status_img('СЕРВЕР У РОЗРОБЦІ', (240, 150, 70))), 540, 1000, t, tl + 1.5, None, dur=0.4, rise=6, shadow=0.4)
    f = soft(f, _icon_row('dc', 'discord.gg/c4py8Cm7e'), 540, 1090, t, tl + 1.75, None, dur=0.45, rise=8, shadow=0.5)
    f = soft(f, _icon_row('yt', 'YouTube: @azovdayz'), 540, 1165, t, tl + 1.95, None, dur=0.45, rise=8, shadow=0.5)
    if T_ACC <= t < T_ACC + 1.2:
        f = over(f, logo_frame(210, cl((t - T_ACC) / 1.0)), 540, 440, 0.5, add=True)
    return f


T_ACC = T_LOGO + 0.6

SCENES = [('hook', 0, T_LIST), ('list', T_LIST, T_NOISE), ('noise', T_NOISE, T_QUIET), ('quiet', T_QUIET, T_Q1), ('q', T_Q1, T_ATM),
          ('atm', T_ATM, T_PHIL), ('phil', T_PHIL, T_AZ), ('az', T_AZ, T_PIL), ('pil', T_PIL, T_CAND), ('cand', T_CAND, T_FIN), ('fin', T_FIN, DUR + 1)]
FN = {'hook': sc_hook, 'list': sc_list, 'noise': sc_noise, 'quiet': sc_quiet, 'q': sc_q, 'atm': sc_atm, 'phil': sc_phil, 'az': sc_az,
      'pil': sc_pil, 'cand': sc_cand, 'fin': sc_fin}
CAPY = {k: 1395 for k in FN}

ACCENTS[:] = [(0.0, 'boom'), (T_NOISE, 'radio'), (T_QUIET, 'drop'), (T_Q1, 'radio'), (T_AZ, 'radio'), (T_PIL, 'radio'),
              (T_LOGO, 'logo'), (T_ACC, 'final'), (wt('ідеальний') - 0.1, 'title'), (wt('одне') - 0.15, 'title'),
              (wt('справді') - 0.15, 'soft'), (wt('атмосферу') - 0.15, 'title'), (wt('кожна', T_PHIL + 4) - 0.1, 'title'),
              (wt('azovstal', T_AZ) - 0.12, 'impact'), (wt('ідеальним', T_CAND) - 0.15, 'title')] + \
             [(a, 'stick') for txt, sz, x, y, dg, a in STK if sz > 40] + [(a, 'tick') for txt, sz, x, y, dg, a in STK if sz <= 40] + \
             [(wt(vw, t0) + vo - 0.1, 'ok') for t0, t1, vt, (vw, vo), mt, (mw, mo), (sw, so) in QS] + \
             [(wt(sw, t0) + so, 'strike') for t0, t1, vt, (vw, vo), mt, (mw, mo), (sw, so) in QS] + \
             [(wt('а', T_PHIL + 3) - 0.1, 'strike')] + [(wt(wd) - 0.05, 'impact2') for _, wd in ATM_W] + \
             [(wt(wd, T_PIL) - 0.1, 'soft') for _, wd, _, _ in PIL] + \
             [(s['t0'], 'cut') for s in SHOTS if s['t0'] not in (0.0,) + SECT]


# ------------------------------------------------------------------ captions: white bold, black outline, amber key words, <= 2 lines
CAP_W = 840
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
            x = 540 - lw * sc / 2
            yy = y + (li - (len(lines) - 1) / 2) * 64 + (1 - p) * 8
            for i in line:
                wa, wb, w = ch[i]
                col = AMBER if w in HOT else (245, 246, 248)
                im = _cw(w, col)
                ww = (im.width - 24) * sc
                pop = 1 + 0.08 * (1 - eo((t - wa) / 0.15)) if t >= wa else 1.0
                f = over(f, im, x + ww / 2, yy, op * (1.0 if t >= wa - 0.02 else 0.55), scale=sc * pop)
                x += ww + gap * sc
    return f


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
    f[1300:1500] *= cache('capgrad', lambda: (1 - 0.35 * np.exp(-((np.arange(1300, 1500, dtype=np.float32) - 1400) / 90) ** 2))[:, None, None])
    f = captions(f, t, CAPY[name])
    f = f + GRAIN[i % 8] * 0.016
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
