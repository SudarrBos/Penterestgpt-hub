

# ================================================================== COMMUNITY / FOUNDERS ERA (video 12)
C12 = f"{WD}/assets/c12"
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
        a *= 1 - ss(t1 - 0.22, t1, t)
    if a <= 0.01:
        return f
    if mode == 'slam':
        sc = 1 + 0.5 * (1 - eo(u / 0.2))
        return over(f, im, cx, cy, min(1, u / 0.08) * (a if t1 else 1), scale=sc, shadow=shadow)
    if mode == 'pop':
        sc = 0.6 + 0.4 * eob(u / 0.32)
        return over(f, im, cx, cy, a, scale=sc, shadow=shadow)
    return over(f, im, cx, cy + (1 - a) * rise, a, blur=(1 - eo(u / 0.28)) * 6, shadow=shadow)


def card(name, wpx, radius=24, border=None, glow=None):
    """real Discord crop as a rounded card (avatars with real faces already blurred in prep12)."""
    def mk():
        im = Image.open(f"{C12}/cards/{name}.png").convert('RGB')
        s = wpx / im.width
        im = im.resize((wpx, int(im.height * s)), Image.LANCZOS).convert('RGBA')
        m = Image.new('L', im.size, 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, fill=255)
        im.putalpha(m)
        ImageDraw.Draw(im).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, outline=border or (255, 255, 255, 55), width=3 if border else 2)
        out = padim(im, 40)
        if glow:
            g = Image.new('RGBA', out.size, (0, 0, 0, 0))
            ImageDraw.Draw(g).rounded_rectangle([40, 40, 40 + im.width, 40 + im.height], radius, outline=glow + (255,), width=10)
            g = g.filter(ImageFilter.GaussianBlur(14))
            g.alpha_composite(out); out = g
        return out
    return cache(('card', name, wpx, border, glow), mk)


def sub_card(name, box, wpx, radius=20, border=None):
    def mk():
        im = Image.open(f"{C12}/cards/{name}.png").convert('RGB').crop(box)
        s = wpx / im.width
        im = im.resize((wpx, int(im.height * s)), Image.LANCZOS).convert('RGBA')
        m = Image.new('L', im.size, 0)
        ImageDraw.Draw(m).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, fill=255)
        im.putalpha(m)
        ImageDraw.Draw(im).rounded_rectangle([0, 0, im.width - 1, im.height - 1], radius, outline=border or (255, 255, 255, 55), width=3)
        return padim(im, 40)
    return cache(('sub', name, box, wpx, border), mk)


def icon(px):
    """the original FOUNDERS ERA emblem, only scaled (no redraw, no recolour)."""
    def mk():
        im = Image.open(f"{C12}/src/icon.png").convert('RGBA')
        bb = im.getbbox(); im = im.crop(bb)
        s = px / im.height
        return padim(im.resize((int(im.width * s), px), Image.LANCZOS), 40)
    return cache(('icon', px), mk)


def icon_shine(px, ph):
    """light sweep restricted to the emblem's own alpha (additive highlight)."""
    base = icon(px)
    a = np.asarray(base, np.float32)[..., 3] / 255
    h, w = a.shape
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    pos = (xx + 0.55 * yy) / (w + 0.55 * h)
    band = np.exp(-((pos - ph) / 0.05) ** 2) * a
    out = np.zeros((h, w, 4), np.float32)
    out[..., 0] = 255; out[..., 1] = 236; out[..., 2] = 190; out[..., 3] = band * 150
    return Image.fromarray(out.astype(np.uint8), 'RGBA')


def wall_bg(f, t, op):
    def mk():
        im = Image.open(f"{C12}/cards/wall.jpg").convert('RGB')
        s = 900 / im.width
        return np.asarray(im.resize((900, int(im.height * s)), Image.BILINEAR), np.float32) / 255
    wl = cache('wall', mk)
    off = int(t * 70) % (wl.shape[0] - H)
    seg = wl[off:off + H]
    f[:, 90:990] = f[:, 90:990] * (1 - op) + seg * op
    return f


# ------------------------------------------------------------------ odometer
DIG_SIZE = 470


def digit(d):
    return metal_text(str(d), DIG_SIZE, tracking=0)


def odometer(v):
    """rolling counter canvas for value v (float >= 1). Each integer passes through the window in order."""
    ims = cache('digs', lambda: [np.asarray(digit(d), np.float32) for d in range(10)])
    CW = max(im.shape[1] for im in ims) - 40
    CH = ims[0].shape[0]
    P = int(CH * 1.0)  # pitch
    WD_ = 2 * CW + 20

    def col(x, cx):
        out = np.zeros((CH, WD_, 4), np.float32)
        d0 = int(math.floor(x)) % 10; fr = x - math.floor(x)
        for k, dd in ((0, d0), (1, (d0 + 1) % 10), (-1, (d0 - 1) % 10)):
            y = int(round((k - fr) * P))
            im = ims[dd]
            h, w = im.shape[:2]
            x0 = int(cx - w / 2)
            sy0, sy1 = max(0, -y), min(h, CH - y)
            sx0, sx1 = max(0, -x0), min(w, WD_ - x0)
            if sy1 <= sy0 or sx1 <= sx0:
                continue
            src = im[sy0:sy1, sx0:sx1]
            dst = out[y + sy0:y + sy1, x0 + sx0:x0 + sx1]
            al = src[..., 3:4] / 255
            dst[..., :3] = src[..., :3] * al + dst[..., :3] * (1 - al)
            dst[..., 3:4] = 255 * (al + dst[..., 3:4] / 255 * (1 - al))
        return out
    ones = v % 10
    tv = math.floor(v / 10) + cl(ones - 9)
    ka = ss(9.0, 10.0, v)
    a = col(ones, WD_ / 2 + ka * (CW / 2 + 10))
    if ka > 0:
        b = col(tv, WD_ / 2 - (CW / 2 + 10))
        b[..., 3] *= ka
        al = b[..., 3:4] / 255
        a[..., :3] = b[..., :3] * al + a[..., :3] * (1 - al)
        a[..., 3:4] = 255 * (al + a[..., 3:4] / 255 * (1 - al))
    yy = np.arange(CH, dtype=np.float32)
    m = np.clip(np.minimum(yy - CH * 0.12, CH * 0.88 - yy) / (CH * 0.12), 0, 1)
    a[..., 3] *= m[:, None]
    return a


def odo_img(v, speed):
    a = odometer(v)
    if speed > 0.5:  # vertical motion blur
        n = 5; sh = min(40, speed * 1.6)
        acc_ = np.zeros_like(a)
        for k in range(n):
            acc_ += np.roll(a, int((k / (n - 1) - 0.5) * sh), 0)
        a = acc_ / n
    return Image.fromarray(a.clip(0, 255).astype(np.uint8), 'RGBA')


TC0 = 0.35
TC1 = wt('п’ятдесят') + 0.32


def count_v(t):
    u = cl((t - TC0) / (TC1 - TC0))
    return 1 + 56 * ease(u) ** 0.72


# ------------------------------------------------------------------ scenes
SCENES = [('count', 0.0, T_MSG), ('msgs', T_MSG, T_MOT), ('mot', T_MOT, T_DEV), ('dev', T_DEV, T_ROLE),
          ('role', T_ROLE, T_ASK), ('ask', T_ASK, T_FIN), ('fin', T_FIN, DUR + 1)]


def scene_count(t):
    f = grad_bg(REDF, 1650, 0.16).copy()
    f = wall_bg(f, t, 0.13)
    f = dust(f, t, 50, 2, 0.22)
    lock = t >= TC1
    v = count_v(t)
    spd = (count_v(t + 1 / FPS) - v) * (DIG_SIZE * 1.2)
    f = glow_disc(f, 540, 820, 300, REDF, 0.10 + 0.35 * math.exp(-(t - TC1) * 3) * lock)
    f = title(f, T('ІГРОВИЙ СЕРВЕР', 96, WHITE, tracking=6), 540, 330, t, 0.08, mode='rise')
    f = title(f, T('ЩЕ НЕ ВІДКРИТО', 96, RED, tracking=6), 540, 445, t, 0.3, mode='rise')
    im = odo_img(v, spd)
    sc = 1.0 + (0.12 * math.exp(-(t - TC1) * 7) if lock else 0)
    f = over(f, im, 540, 830, min(1, t / 0.25), scale=sc, shadow=0.8)
    if lock:
        f = burst(f, t, TC1, 540, 830, 70, 31)
        w = int(360 * eo((t - TC1) / 0.4)); f = bar(f, 540 - w // 2, 1035, w, 7, RED)
    f = title(f, T('УЧАСНИКІВ СПІЛЬНОТИ', 54, SILVER, 'oswald', 'Bold', 12), 540, 1095, t, 0.5, rise=10)
    if t >= TC1 + 0.15:
        f = title(f, card('wel57_txt', 380, border=RED + (255,)), 540, 1225, t, TC1 + 0.15, rise=14, shadow=0.6)
        f = title(f, T('ПРИВІТАННЯ НОВОГО УЧАСНИКА · DISCORD', 22, (160, 165, 172), 'inter', 'Bold', 3), 540, 1150, t, TC1 + 0.25, rise=6, shadow=0.4)
    return f


MSGS = [('msg_doogle', wt('підтримуєте') - 0.1, 470, True, 880), ('msg_sprite', wt('ділитеся') - 0.1, 705, True, 900),
        ('msg_flip', wt('нетерпінням') - 0.15, 945, False, 660), ('msg_stas', wt('чекаєте') - 0.1, 1130, False, 580)]


def scene_msgs(t):
    u = t - T_MSG
    f = grad_bg(REDF, 1600, 0.14, GOLDF, 500, 0.05).copy()
    f = dust(f, t, 50, 4, 0.2)
    if u < 0.3:
        k_ = 0.35 + 0.65 * ease(u / 0.3); f = f * k_ + BLACK * (1 - k_)
    f = title(f, pill('СПРАВЖНІ ПОВІДОМЛЕННЯ · DISCORD AZOVSTAL', 24, (16, 18, 22, 210), (210, 214, 220), RED + (255,), 'inter', 'Bold', 4), 540, 300, t, T_MSG + 0.1, rise=8, shadow=0.4)
    for i, (nm, ta, y, key, cw) in enumerate(MSGS):
        if t < ta:
            continue
        p = eo((t - ta) / 0.45)
        foc = key and t < ta + 1.6
        im = card(nm, cw, border=(GOLD + (255,)) if key else None, glow=GOLD if key else None)
        par = 10 * math.sin(t * 0.8 + i) + (i - 1.5) * 8 * (t - T_MSG)
        sc = (0.9 + 0.1 * p) * (1.03 if foc else 1.0)
        dim = 1.0 if key or t < ta + 0.8 else 0.9
        x = (540 if key else 470) + (1 - p) * (160 if i % 2 else -160)
        f = over(f, persp(im, (1 - p) * (8 if i % 2 else -8)), x, y - par * 0.4, p * dim, scale=sc, shadow=0.85)
    return f


MOT_WORDS = [('ВАША', 'ПІДТРИМКА', wt('підтримка') - 0.12), ('НАШЕ', 'НАТХНЕННЯ', wt('натхнення') - 0.12),
             ('НАША', 'МОТИВАЦІЯ', wt('наснагу') - 0.12), ('СПІЛЬНА', 'МЕТА', wt('рухатися') - 0.05)]


def scene_mot(t):
    u = t - T_MOT
    f = grad_bg(REDF, 1700, 0.2, GOLDF, 450, 0.04).copy()
    f = dust(f, t, 60, 5, 0.22, up=1.2)
    if u < 0.3:
        k_ = 0.35 + 0.65 * ease(u / 0.3); f = f * k_ + BLACK * (1 - k_)
    k = max([i for i, w in enumerate(MOT_WORDS) if t >= w[2]] or [-1])
    if k >= 0:
        a1, a2, ts = MOT_WORDS[k]
        te = MOT_WORDS[k + 1][2] if k + 1 < len(MOT_WORDS) else T_DEV + 0.05
        f = title(f, T(a1, 64, SILVER, 'oswald', 'Bold', 14), 540, 285, t, ts, te, rise=10, shadow=0.5)
        f = title(f, T(a2, 150, RED if k % 2 == 0 else WHITE, tracking=6), 540, 400, t, ts + 0.05, te, mode='slam', shadow=0.8)
        # progress dots
        for j in range(4):
            col = RED if j <= k else (90, 94, 102)
            f = bar(f, 540 - 70 + j * 38, 520, 22, 6, col, 0.9)
    tsw = wt('продовжувати') - 0.1
    zoom = 1.0 + 0.05 * ease(u / 5)
    f = hero(f, t, [(T_MOT, 'heart')], 540, 760, T_MOT + 0.05, tsw, enter='bottom', focus=0.25, zoom=zoom, bottom=H - 40, out_mode='fade')
    f = hero(f, t, [(tsw - 0.2, 'serious')], 540, 840, tsw - 0.2, T_DEV, enter='fade', focus=0.3, zoom=1.0 + 0.04 * ease((t - tsw) / 3), bottom=H - 220)
    return f


def scene_dev(t):
    u = t - T_DEV
    f = grad_bg(REDF, 1650, 0.14).copy()
    f = dust(f, t, 40, 6, 0.18)
    if u < 0.3:
        k_ = 0.35 + 0.65 * ease(u / 0.3); f = f * k_ + BLACK * (1 - k_)
    f = title(f, T('МАКСИМУМ', 140, WHITE, tracking=6), 540, 290, t, wt('максимум') - 0.1, mode='slam')
    f = title(f, T('ЗУСИЛЬ', 140, RED, tracking=8), 540, 420, t, wt('зусиль') - 0.1, mode='slam')
    # real devlog post, slowly scrolling inside a tilted window
    def mk():
        return card('devlog', 800, radius=26)
    dv = cache('devcard', mk)
    WH = 640
    off = 40 + 300 * ease((u - 0.6) / 4.5)
    win = dv.crop((0, int(off), dv.width, int(off) + WH))
    a = np.asarray(win, np.float32)
    yy = np.arange(WH, dtype=np.float32)
    a[..., 3] *= np.clip(np.minimum(yy, WH - yy) / 60, 0, 1)[:, None]
    win = Image.fromarray(a.astype(np.uint8), 'RGBA')
    p = eo((u - 0.1) / 0.5)
    f = over(f, persp(win, 5 * (1 - p) + 1.2 * math.sin(t * 0.7), -3), 490, 900 + (1 - p) * 90, p, shadow=0.9)
    f = title(f, pill('ЩОДЕННИК РОЗРОБКИ · DEVLOG #001', 24, (16, 18, 22, 220), (215, 218, 224), RED + (255,), 'inter', 'Bold', 4), 490, 548, t, T_DEV + 0.3, rise=8, shadow=0.4)
    f = hero(f, t, [(T_DEV, 'serious'), (wt('марними') - 0.1, 'thumbs')], 800, 420, T_DEV + 0.4, T_ROLE, enter='right', focus=0.3, bottom=H - 60)
    return f


ROLE_LINES = [('ЕКСКЛЮЗИВНА РОЛЬ', T_ROLE + 1.05), ('ПОСТІЙНА ВІДЗНАКА', wt('роль', T_ROLE) - 0.05),
              ('ПІДТВЕРДЖЕННЯ ТОГО, ЩО ТИ|БУВ З НАМИ ВІД ПОЧАТКУ', wt('засновників') - 0.1)]


def scene_role(t):
    u = t - T_ROLE
    f = grad_bg(GOLDF, 620, 0.10).copy()
    f = gold_rays(f, t, 540, 600, 0.07 * ss(T_ROLE, T_ROLE + 1.2, t) * (1 - 0.6 * ss(T_ISSUED, T_ISSUED + 0.5, t)))
    f = dust(f, t, 45, 21, 0.35, col=(1.0, 0.85, 0.55), up=1.1)
    if u < 0.35:
        f = f * (0.3 + 0.7 * ease(u / 0.35))
    iss = ss(T_ISSUED, T_ISSUED + 0.55, t)
    tr = T_ROLE + 0.2
    if t >= tr:
        v = t - tr
        p = eo(v / 0.9)
        cy = 590 - 250 * iss
        px = int(430 - 260 * iss)
        f = glow_disc(f, 540, cy, 230 - 120 * iss, GOLDF, 0.22 * min(1, v / 0.4) + 0.45 * math.exp(-v * 3))
        if v > 0.15:
            f = burst(f, t, tr + 0.2, 540, cy, 50, 23, col=(1.0, 0.85, 0.5))
        im = icon(430)
        sc = (0.55 + 0.45 * p) * (px / 430) * (1 + 0.012 * math.sin(t * 1.4))
        f = over(f, im, 540, cy + 6 * math.sin(t * 1.5), min(1, v / 0.25), blur=(1 - eo(v / 0.5)) * 8, scale=sc, shadow=0.85)
        sw = ((v - 0.9) % 2.4) / 0.8
        if v > 0.9 and sw < 1 and iss < 0.5:
            f = over(f, icon_shine(430, sw * 1.4 - 0.2), 540, cy + 6 * math.sin(t * 1.5), 1.0 - iss * 2, scale=sc, add=True)
    out = 1 - iss
    if out > 0.01:
        f = title(f, metal_text('FOUNDERS ERA', 118, tracking=6, tint=GTINT), 540, 905, t, T_ROLE + 0.75, T_ISSUED + 0.3, mode='slam', shadow=0.8)
        for i, (txt, ts) in enumerate(ROLE_LINES):
            te = ROLE_LINES[i + 1][1] if i + 1 < len(ROLE_LINES) else T_ISSUED + 0.3
            if '|' in txt:
                l1, l2 = txt.split('|')
                f = title(f, T(l1, 46, WHITE, tracking=3), 540, 1010, t, ts, te, rise=10, shadow=0.6)
                f = title(f, T(l2, 46, WHITE, tracking=3), 540, 1066, t, ts + 0.06, te, rise=10, shadow=0.6)
            else:
                f = title(f, T(txt, 62, GOLD if i == 0 else WHITE, tracking=5), 540, 1030, t, ts, te, rise=10, shadow=0.6)
        f = title(f, pill('ОТРИМАТИ МОЖНА ЛИШЕ ДО ВІДКРИТТЯ СЕРВЕРА', 30, (16, 18, 22, 225), WHITE, RED + (255,), 'oswald', 'Bold', 3, 30), 540, 1170, t, T_ROLE + 1.6, T_ISSUED + 0.3, rise=10, shadow=0.6)
    if t >= T_ISSUED:
        f = title(f, T('ОБІЦЯНУ РОЛЬ', 84, WHITE, tracking=5), 540, 505, t, T_ISSUED + 0.35, mode='rise')
        f = title(f, T('ВЖЕ ВИДАНО', 100, GOLD, tracking=6), 540, 610, t, T_ISSUED + 0.5, mode='slam')
        for j, (nm, y, w_) in enumerate([('role_row', 750, 760), ('msg_doogle', 885, 760), ('msg_roy', 1012, 560), ('chips', 1160, 760)]):
            ta = T_ISSUED + 0.6 + j * 0.25
            if t < ta:
                continue
            q = eo((t - ta) / 0.4)
            im = card(nm, w_, border=GOLD + (255,) if j == 0 else None, glow=GOLD if j == 0 else None)
            f = over(f, im, 505 + (1 - q) * (120 if j % 2 else -120), y + 4 * math.sin(t + j), q, scale=0.92 + 0.08 * q, shadow=0.85)
    return f


def scene_ask(t):
    u = t - T_ASK
    f = grad_bg(REDF, 1700, 0.14, GOLDF, 420, 0.04).copy()
    f = dust(f, t, 55, 8, 0.22)
    if u < 0.3:
        k_ = 0.35 + 0.65 * ease(u / 0.3); f = f * k_ + BLACK * (1 - k_)
    tq = wt('хотіли') - 0.15
    f = title(f, T('ЩО ЩЕ ВИ ХОТІЛИ Б', 88, WHITE, tracking=5), 540, 300, t, tq, mode='rise')
    f = title(f, T('ОТРИМАТИ НАЗАВЖДИ?', 96, RED, tracking=5), 540, 410, t, wt('отримати') - 0.1, mode='slam')
    te = wt('тих') - 0.3
    f = title(f, T('«Ексклюзивно для тих, хто з нами', 40, (215, 218, 224), 'inter', 'SemiBold', 1), 540, 520, t, te, rise=8, shadow=0.5)
    f = title(f, T('ще до відкриття»', 40, (215, 218, 224), 'inter', 'SemiBold', 1), 540, 572, t, te + 0.08, rise=8, shadow=0.5)
    tc = seg_start('c8') - 0.15
    if t >= tc:
        q = eob((t - tc) / 0.4)
        f = over(f, pill('ПИШІТЬ СВОЇ ІДЕЇ В КОМЕНТАРЯХ', 44, RED + (255,), WHITE, None, 'oswald', 'Bold', 3, 34), 505, 690, min(1, (t - tc) / 0.15), scale=0.8 + 0.2 * q, shadow=0.7)
        f = comment_icon(f, 505, 800, t, tc)
    poses = [(T_ASK, 'think'), (tq + 1.0, 'skeptic'), (seg_start('c7'), 'think'), (tc, 'point')]
    f = hero(f, t, poses, 520, 760, T_ASK + 0.1, T_FIN, enter='bottom', focus=0.25, zoom=1.0 + 0.04 * ease(u / 8), bottom=H - 40)
    return f


def comment_icon(f, cx, cy, t, t0):
    def mk():
        S = 3; s = 84
        im = Image.new('RGBA', (s * S, s * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.ellipse([4 * S, 6 * S, 80 * S, 66 * S], fill=(236, 238, 240, 255))
        d.polygon([(20 * S, 56 * S), (14 * S, 80 * S), (40 * S, 62 * S)], fill=(236, 238, 240, 255))
        for k in range(3):
            x = (26 + k * 16) * S
            d.ellipse([x - 5 * S, 31 * S, x + 5 * S, 41 * S], fill=(16, 18, 22, 255))
        return im.resize((s, s), Image.LANCZOS)
    im = cache('cicon', mk)
    u = t - t0
    if u < 0:
        return f
    bob = 6 * math.sin(t * 4)
    return over(f, im, cx, cy + bob, min(1, u / 0.2), scale=0.6 + 0.4 * eob(u / 0.4), shadow=0.6)


def scene_fin(t):
    u = t - T_FIN
    T_LOGO = wt('azovstal', T_FIN) - 0.12
    lg = ss(T_LOGO, T_LOGO + 0.5, t)
    f = grad_bg(REDF, 1750, 0.18 + 0.1 * lg, GOLDF, 600, 0.03).copy()
    f = dust(f, t, 60, 9, 0.25)
    if u < 0.3:
        k_ = 0.35 + 0.65 * ease(u / 0.3); f = f * k_ + BLACK * (1 - k_)
    t1 = seg_end('c9') + 0.15
    f = title(f, T('ДЯКУЄМО', 150, WHITE, tracking=8), 540, 300, t, wt('дякуємо') - 0.1, t1, mode='slam')
    f = title(f, T('КОЖНОМУ', 150, RED, tracking=8), 540, 450, t, wt('кожному') - 0.1, t1, mode='slam')
    f = title(f, T('ВИ — ЧАСТИНА', 104, WHITE, tracking=6), 540, 300, t, t1, T_LOGO + 0.1, mode='rise')
    f = title(f, T('НАШОЇ ІСТОРІЇ', 104, RED, tracking=6), 540, 420, t, t1 + 0.12, T_LOGO + 0.1, mode='rise')
    f = hero(f, t, [(T_FIN, 'heart')], 540, 760, T_FIN + 0.05, T_LOGO + 0.35, enter='bottom', focus=0.25, bottom=H - 40, out_mode='fade')
    if t >= T_LOGO:
        v = t - T_LOGO
        f = glow_disc(f, 540, 640, 220, REDF, 0.25 * min(1, v / 0.4) + 0.4 * math.exp(-v * 4))
        f = burst(f, t, T_LOGO + 0.05, 540, 640, 60, 41)
        f = over(f, a_logo(260), 540, 640, min(1, v / 0.15), scale=1 + 0.35 * (1 - eo(v / 0.25)), shadow=0.8)
        f = title(f, T('МИ ТІЛЬКИ', 104, WHITE, tracking=6), 540, 880, t, wt('тільки', T_LOGO) - 0.2, mode='rise')
        f = title(f, T('ПОЧИНАЄМО', 128, RED, tracking=8), 540, 1000, t, wt('починаємо', T_LOGO) - 0.12, mode='slam')
        tw = VO_END + 0.15
        f = title(f, metal_text('AZOVSTAL DAYZ', 62, 'inter', 'Bold', 16), 540, 1125, t, tw, rise=8, shadow=0.5)
        f = title(f, dc_badge(84), 300, 1245, t, tw + 0.25, mode='pop', shadow=0.6)
        f = title(f, T('Посилання в профілі', 44, (220, 223, 228), 'inter', 'SemiBold', 1), 575, 1245, t, tw + 0.32, rise=6, shadow=0.5)
    return f


FN = {'count': scene_count, 'msgs': scene_msgs, 'mot': scene_mot, 'dev': scene_dev, 'role': scene_role, 'ask': scene_ask, 'fin': scene_fin}
CAPY = {'count': 1400, 'msgs': 1300, 'mot': 1420, 'dev': 1330, 'role': 1420, 'ask': 1420, 'fin': 1420}

# ------------------------------------------------------------------ accents (read by audio12)
COUNT_TICKS = []
for n_ in range(2, 58):
    lo, hi = TC0, TC1
    for _ in range(40):
        mid = (lo + hi) / 2
        if count_v(mid) < n_: lo = mid
        else: hi = mid
    COUNT_TICKS.append(round(hi, 4))
acc(TC1, 'lock')
acc(T_MSG, 'whoosh')
for nm, ta, y, key, cw in MSGS:
    acc(ta, 'notif')
acc(T_MOT, 'whoosh')
for a1, a2, ts in MOT_WORDS:
    acc(ts + 0.05, 'soft')
acc(T_DEV, 'swipe'); acc(wt('максимум') - 0.1, 'impact'); acc(wt('зусиль') - 0.1, 'hit')
acc(T_ROLE + 0.2, 'reward'); acc(T_ROLE + 0.75, 'stamp'); acc(T_ROLE + 1.1, 'shimmer')
acc(T_ISSUED + 0.15, 'whoosh'); acc(T_ISSUED + 0.3, 'stamp')
acc(T_ASK, 'whoosh'); acc(wt('отримати') - 0.1, 'soft'); acc(seg_start('c8') - 0.15, 'notif')
acc(T_FIN, 'whoosh'); acc(wt('дякуємо') - 0.1, 'soft')
acc(wt('azovstal', T_FIN) - 0.12, 'logo'); acc(wt('починаємо', T_FIN) - 0.12, 'impact'); acc(VO_END + 0.15, 'shimmer')

VIG = None
GRAIN = None
CAP_CX, CAP_W = 505, 760


def captions(f, t, y):
    for ch in CHUNKS:
        a0, a1 = ch[0][0], ch[-1][1]
        nxt = [c for c in CHUNKS if c[0][0] > a0]
        end = min(a1 + 0.35, nxt[0][0][0] - 0.06) if nxt else a1 + 0.35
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
    for tf, k in [(TC1, 0.35), (T_ROLE + 0.2, 0.22), (T_ISSUED + 0.3, 0.08), (wt('azovstal', T_FIN) - 0.12, 0.25)]:
        if tf - 0.01 <= t < tf + 0.22:
            f = f + (1 - (t - tf) / 0.22) * k
    if TC1 <= t < TC1 + 0.35:
        sh = 12 * math.exp(-(t - TC1) * 9)
        if sh > 0.5:
            r = np.random.default_rng(i)
            f = np.roll(f, (int(r.uniform(-sh, sh)), int(r.uniform(-sh, sh))), (0, 1))
    f = f + GRAIN[(i // 2) % 8] * 0.014
    if t < 0.08:
        f = f * ss(0, 0.08, t)
    if t > DUR - 0.45:
        f = f * (1 - ss(DUR - 0.45, DUR, t)) + BLACK * ss(DUR - 0.45, DUR, t)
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
