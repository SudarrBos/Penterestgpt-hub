# ================================================================== DEVELOPMENT UPDATE (video 13)
C13 = f"{WD}/assets/c13"
C12 = f"{WD}/assets/c12"
AMBER = (232, 170, 64)
AMBERF = np.array(AMBER, np.float32) / 255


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


def card(name, wpx, radius=22, border=None, glow=None, folder=C13):
    """real Discord / TikTok crop as a rounded card (real-face avatars already blurred in prep13)."""
    def mk():
        im = Image.open(f"{folder}/cards/{name}.png").convert('RGB')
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


def wall_bg(f, t, op):
    def mk():
        im = Image.open(f"{C12}/cards/wall.jpg").convert('RGB')
        s = 900 / im.width
        return np.asarray(im.resize((900, int(im.height * s)), Image.BILINEAR), np.float32) / 255
    wl = cache('wall', mk)
    off = int(t * 60) % (wl.shape[0] - H)
    f[:, 90:990] = f[:, 90:990] * (1 - op) + wl[off:off + H] * op
    return f


def tech_grid(f, t, op=0.06, col=(0.85, 0.9, 1.0)):
    def mk():
        g = np.zeros((H, W), np.float32)
        g[::60, :] = 1; g[:, ::60] = 1
        g[::300, :] = 2.2; g[:, ::300] = 2.2
        return g
    g = cache('grid', mk)
    sweep = np.exp(-((np.arange(H, dtype=np.float32) - (t * 380) % (H + 600) + 300) / 160) ** 2)[:, None]
    a = (g * (0.6 + 1.6 * sweep) * op)[..., None]
    return f * (1 - a * 0.5) + np.array(col, np.float32) * a * 0.5


def scanlines(f, op=0.05):
    m = cache('scan', lambda: (np.arange(H) % 4 < 2).astype(np.float32)[:, None, None])
    return f * (1 - op * m)


# ------------------------------------------------------------------ status icons
def ic_check(s=46):
    def mk():
        S = 4; im = Image.new('RGBA', (s * S, s * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.ellipse([0, 0, s * S - 1, s * S - 1], fill=RED + (255,))
        d.line([(s * S * .27, s * S * .52), (s * S * .44, s * S * .68), (s * S * .74, s * S * .34)], fill=(255, 255, 255, 255), width=int(s * S * .11), joint='curve')
        return im.resize((s, s), Image.LANCZOS)
    return cache(('chk', s), mk)


def ic_dot(s=46, k=1.0):
    def mk():
        S = 4; im = Image.new('RGBA', (s * S, s * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.ellipse([0, 0, s * S - 1, s * S - 1], outline=AMBER + (255,), width=int(s * S * .09))
        r = s * S * .22
        d.ellipse([s * S / 2 - r, s * S / 2 - r, s * S / 2 + r, s * S / 2 + r], fill=AMBER + (255,))
        return im.resize((s, s), Image.LANCZOS)
    return cache(('dot', s), mk)


def glass_panel(w, h, border=RED, title_txt=None):
    def mk():
        S = 2
        im = Image.new('RGBA', (w * S, h * S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, w * S - 1, h * S - 1], 26 * S, fill=(14, 16, 20, 226), outline=(255, 255, 255, 40), width=2 * S)
        d.rounded_rectangle([0, 0, w * S - 1, h * S - 1], 26 * S, outline=border + (150,), width=3 * S)
        # corner brackets
        L = 46 * S
        for (x, y, dx, dy) in [(14, 14, 1, 1), (w - 14, 14, -1, 1), (14, h - 14, 1, -1), (w - 14, h - 14, -1, -1)]:
            x *= S; y *= S
            d.line([(x, y), (x + dx * L, y)], fill=border + (255,), width=4 * S)
            d.line([(x, y), (x, y + dy * L)], fill=border + (255,), width=4 * S)
        im = im.resize((w, h), Image.LANCZOS)
        if title_txt:
            tx = text_img(title_txt, 'inter', 22, 'Bold', 5, (170, 176, 184), pad=10)
            im.alpha_composite(tx, (40, 30))
            ImageDraw.Draw(im).line([(40, 82), (w - 40, 82)], fill=(255, 255, 255, 38), width=2)
        return padim(im, 40)
    return cache(('glass', w, h, border, title_txt), mk)


# ------------------------------------------------------------------ PROJECT ZERO concept footage (owner's earlier TikTok, monitor area only)
PZ_N = 431
VW, VH = 860, 451


def pz_frame(t, grade=0.0):
    idx = int(30 + (t - T_PZ) * 30 * 0.92) % PZ_N + 1
    key = ('pz', idx)
    if key not in _C:
        if len([k for k in _C if isinstance(k, tuple) and k[0] == 'pz']) > 6:
            for k in [k for k in list(_C) if isinstance(k, tuple) and k[0] == 'pz']:
                del _C[k]
        im = Image.open(f"{C13}/pz/{idx:04d}.jpg").convert('RGB').resize((VW, VH), Image.LANCZOS)
        _C[key] = np.asarray(im, np.float32) / 255
    a = _C[key]
    if grade > 0:
        lum = a.mean(-1, keepdims=True)
        a = a * (1 - grade) + (lum * 0.75 + 0.03) * grade
    return a


def pz_panel(t, grade, label_k):
    a = pz_frame(t, grade)
    S = 1
    rgba = np.concatenate([a * 255, np.full((VH, VW, 1), 255, np.float32)], -1)
    m = cache('pzmask', lambda: np.asarray(_rr_mask(VW, VH, 22), np.float32)[..., None] / 255)
    rgba[..., 3:4] *= m
    im = Image.fromarray(rgba.clip(0, 255).astype(np.uint8), 'RGBA')
    ImageDraw.Draw(im).rounded_rectangle([0, 0, VW - 1, VH - 1], 22, outline=(255, 255, 255, 70), width=2)
    if label_k > 0:
        lb = pill('КОНЦЕПТ — У РОЗРОБЦІ', 30, (181, 31, 43, 240), WHITE, None, 'oswald', 'Bold', 3, 28)
        la = lb.copy(); la.putalpha(la.getchannel('A').point(lambda v: int(v * label_k)))
        im.alpha_composite(la, (18, 14))
    return padim(im, 40)


def _rr_mask(w, h, r):
    m = Image.new('L', (w * 3, h * 3), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, w * 3 - 1, h * 3 - 1], r * 3, fill=255)
    return m.resize((w, h), Image.LANCZOS)


# ------------------------------------------------------------------ scenes
SCENES = [('intro', 0.0, T_PZ), ('pz', T_PZ, T_TEST), ('test', T_TEST, T_THX), ('thx', T_THX, T_BETA), ('beta', T_BETA, T_DC),
          ('dc', T_DC, T_GIVE), ('give', T_GIVE, T_FIN), ('fin', T_FIN, DUR + 1)]


def fade_in(f, t, t0, d=0.3):
    u = t - t0
    if u < d:
        k_ = 0.35 + 0.65 * ease(u / d); f = f * k_ + BLACK * (1 - k_)
    return f


def scene_intro(t):
    f = grad_bg(REDF, 1500, 0.2).copy()
    f = tech_grid(f, t, 0.05)
    f = dust(f, t, 50, 2, 0.22)
    v = t - 0.1
    if v >= 0:
        f = glow_disc(f, 540, 520, 230, REDF, 0.25 * min(1, v / 0.4) + 0.5 * math.exp(-v * 4))
        f = burst(f, t, 0.12, 540, 520, 60, 3)
        f = over(f, a_logo(230), 540, 520, min(1, v / 0.12), scale=1 + 0.4 * (1 - eo(v / 0.25)), shadow=0.8)
    f = title(f, T('ВАЖЛИВЕ', 150, WHITE, tracking=8), 540, 780, t, 0.4, mode='slam')
    f = title(f, T('ОНОВЛЕННЯ', 150, RED, tracking=8), 540, 935, t, 0.7, mode='slam')
    if t > 1.0:
        w = int(380 * eo((t - 1.0) / 0.4)); f = bar(f, 540 - w // 2, 1035, w, 6, RED)
    f = title(f, metal_text('DEVELOPMENT UPDATE', 56, 'inter', 'Bold', 14), 540, 1100, t, 1.05, rise=10, shadow=0.5)
    return f


def scene_pz(t):
    u = t - T_PZ
    f = grad_bg(REDF, 1600, 0.12).copy()
    f = tech_grid(f, t, 0.035)
    f = dust(f, t, 40, 3, 0.18)
    f = fade_in(f, t, T_PZ)
    t_conc = wt('концепт') - 0.1
    t_int = wt('інтегровано') - 0.2
    so = ss(T_SORRY, T_SORRY + 0.6, t)
    grade = 0.35 * ss(t_conc, t_conc + 0.5, t) + 0.35 * so
    # titles (before apology)
    f = title(f, T('ЕКРАН ЗАВАНТАЖЕННЯ', 74, SILVER, tracking=6), 540, 300, t, T_PZ + 0.1, T_SORRY + 0.15, rise=10, shadow=0.5)
    f = title(f, metal_text('PROJECT ZERO', 120, tracking=10), 540, 405, t, T_PZ + 0.3, T_SORRY + 0.15, mode='slam', shadow=0.8)
    # footage panel: moves up and shrinks for the apology
    p = eo(u / 0.6)
    cy = 715 - 240 * so
    sc = (0.92 + 0.08 * p) * (1 - 0.2 * so)
    lab = ss(T_PZ + 0.7, T_PZ + 0.95, t)
    pan = pz_panel(t, grade, lab)
    f = glow_disc(f, 540, cy, 420, REDF, 0.06)
    f = over(f, persp(pan, 2.5 * math.sin(t * 0.5) * (1 - so), -2), 540, cy + (1 - p) * 60, p, scale=sc, shadow=0.9)
    f = title(f, T('ЗАПИС З ПОПЕРЕДНЬОГО РОЛИКУ', 22, (150, 156, 164), 'inter', 'Bold', 4), 540, 965, t, T_PZ + 0.9, T_SORRY + 0.15, rise=6, shadow=0.4)
    if t >= t_int:
        f = title(f, pill('ІНТЕГРАЦІЯ В DAYZ — ТРИВАЄ', 34, (16, 18, 22, 230), AMBER, AMBER + (255,), 'oswald', 'Bold', 3, 30), 540, 1060, t, t_int, T_SORRY + 0.15, rise=10, shadow=0.6)
    # apology
    if t >= T_SORRY:
        f = title(f, T('ПЕРЕПРОШУЄМО', 112, WHITE, tracking=6), 540, 735, t, T_SORRY + 0.1, mode='rise')
        f = title(f, T('Це був робочий концепт,', 40, (215, 218, 224), 'inter', 'SemiBold', 1), 540, 830, t, T_SORRY + 0.35, rise=8, shadow=0.5)
        f = title(f, T('а не фінальна реалізація', 40, (215, 218, 224), 'inter', 'SemiBold', 1), 540, 880, t, T_SORRY + 0.45, rise=8, shadow=0.5)
        ta = T_SORRY + 0.8
        if t >= ta:
            q = eo((t - ta) / 0.45)
            f = title(f, T('НАША ВІДПОВІДЬ ПІД ПОПЕРЕДНІМ РОЛИКОМ · TIKTOK', 20, (150, 156, 164), 'inter', 'Bold', 3), 505, 960, t, ta, rise=6, shadow=0.4)
            f = over(f, card('tt_concept', 700), 505, 1145 + (1 - q) * 40, q, scale=0.94 + 0.06 * q, shadow=0.85)
    return f


TEST_ROWS = [('ТЕХНІЧНІ ВИПРОБУВАННЯ ТРИВАЮТЬ', 'dot'), ('СТАБІЛЬНІСТЬ КЛІЄНТА — ПІДТВЕРДЖЕНО В ТЕСТАХ', 'chk'),
             ('РЕАЛЬНИЙ ПРОГРЕС ЗАВАНТАЖЕННЯ', 'chk'), ('УКРАЇНСЬКА ЛОКАЛІЗАЦІЯ', 'chk'), ('PROJECT ZERO — IN DEVELOPMENT', 'dot')]


def _row_times():
    a = T_TEST + 0.75
    b = wt('розробку') - 0.15
    ts = [a + (b - a) * k / 4 for k in range(5)]
    return ts


ROW_T = _row_times()


def scene_test(t):
    u = t - T_TEST
    f = grad_bg(REDF, 1650, 0.12).copy()
    f = tech_grid(f, t, 0.06)
    f = dust(f, t, 40, 6, 0.16)
    f = fade_in(f, t, T_TEST)
    t_goal = seg_start('d6') - 0.15
    f = title(f, T('ТЕХНІЧНІ', 112, WHITE, tracking=8), 540, 300, t, T_TEST + 0.05, t_goal + 0.1, mode='slam')
    f = title(f, T('ВИПРОБУВАННЯ', 112, RED, tracking=6), 540, 420, t, T_TEST + 0.25, t_goal + 0.1, mode='slam')
    f = title(f, T('ФІНАЛЬНИЙ ЕКРАН', 100, WHITE, tracking=6), 540, 300, t, t_goal + 0.1, mode='rise')
    f = title(f, T('ЗАВАНТАЖЕННЯ — У РОЗРОБЦІ', 64, RED, tracking=4), 540, 410, t, t_goal + 0.25, mode='rise')
    # glass status panel
    PW, PH = 860, 700
    p = eo((u - 0.2) / 0.5)
    pcy = 870
    f = over(f, glass_panel(PW, PH, RED, 'AZOVSTAL DAYZ  ·  DEV STATUS'), 540, pcy + (1 - p) * 50, p, shadow=0.9)
    x0 = 540 - PW // 2 + 50
    for k, (txt, kind) in enumerate(TEST_ROWS):
        ta = ROW_T[k]
        if t < ta:
            continue
        q = eo((t - ta) / 0.35)
        y = pcy - PH // 2 + 145 + k * 92
        if k:
            f = bar(f, x0, y - 46, PW - 100, 1, (255, 255, 255), 0.10 * q)
        ic = ic_check() if kind == 'chk' else ic_dot()
        puls = 1.0 if kind == 'chk' else 0.65 + 0.35 * math.sin((t - ta) * 5)
        f = over(f, ic, x0 + 23 + (1 - q) * -30, y, q * puls, scale=0.6 + 0.4 * eob((t - ta) / 0.35))
        im = T(txt, 40 if len(txt) < 34 else 28, WHITE if kind == 'chk' else AMBER, 'oswald', 'Bold', 2)
        f = over(f, im, x0 + 70 + im.width / 2 - 28 + (1 - q) * 40, y, q, shadow=0.5)
    # indeterminate build bar (no percentage: not finished)
    tb = ROW_T[-1] + 0.2
    if t >= tb:
        q = eo((t - tb) / 0.4)
        by = pcy + PH // 2 - 62
        bw = PW - 100
        f = bar(f, x0, by, bw, 14, (40, 44, 52), q)
        ph = ((t - tb) * 0.55) % 1.0
        sx = x0 + int((ph * 1.4 - 0.4) * bw); sw = int(bw * 0.4)
        a_, b_ = max(x0, sx), min(x0 + bw, sx + sw)
        if b_ > a_:
            f = bar(f, a_, by, b_ - a_, 14, RED, q)
        f = title(f, T('PROJECT ZERO · IN DEVELOPMENT', 22, (170, 176, 184), 'inter', 'Bold', 4), 540, by - 32, t, tb, rise=4, shadow=0.3)
    return f


THX_CARDS = [('dc_dixen', 540, 590, 820), ('tt_top', 300, 735, 450), ('tt_mars', 770, 750, 450), ('tt_kosher', 300, 845, 450),
             ('tt_tush', 770, 860, 450), ('tt_wait', 540, 990, 760)]


def scene_thx(t):
    u = t - T_THX
    f = grad_bg(REDF, 1700, 0.18, GOLDF, 500, 0.04).copy()
    f = dust(f, t, 60, 5, 0.22, up=1.2)
    f = fade_in(f, t, T_THX)
    t_mot = seg_start('d8') - 0.1
    f = title(f, T('ДЯКУЄМО', 140, WHITE, tracking=8), 540, 300, t, T_THX + 0.05, t_mot, mode='slam')
    f = title(f, T('ЗА ВАШУ ПІДТРИМКУ', 72, RED, tracking=5), 540, 415, t, wt('підтримку') - 0.1, t_mot, mode='rise')
    f = title(f, T('ВИ НАС', 120, WHITE, tracking=8), 540, 300, t, t_mot, mode='rise')
    f = title(f, T('МОТИВУЄТЕ', 140, RED, tracking=8), 540, 420, t, wt('мотивує') - 0.1, mode='slam')
    f = title(f, T('СПРАВЖНІ КОМЕНТАРІ · TIKTOK + DISCORD', 22, (160, 165, 172), 'inter', 'Bold', 4), 540, 500, t, T_THX + 0.5, rise=6, shadow=0.4)
    f = hero(f, t, [(T_THX, 'heart')], 540, 640, T_THX + 0.05, T_BETA, enter='bottom', focus=0.25, zoom=1.0 + 0.03 * ease(u / 8), bottom=H + 40)
    span = (seg_end('d8') - 0.8) - (T_THX + 0.5)
    for i, (nm, x, y, w_) in enumerate(THX_CARDS):
        ta = T_THX + 0.5 + span * i / (len(THX_CARDS) - 1)
        if t < ta:
            continue
        q = eo((t - ta) / 0.4)
        im = card(nm, w_)
        bob = 4 * math.sin(t * 1.2 + i)
        f = over(f, im, x + (1 - q) * (90 if x > 540 else -90), y + bob, q, scale=0.85 + 0.15 * eob((t - ta) / 0.4), shadow=0.85)
    return f


def scene_beta(t):
    u = t - T_BETA
    f = grad_bg(REDF, 1050, 0.28 + 0.1 * math.sin(t * 1.3)).copy()
    # horizon line + light streak
    hz = 1000
    glow = cache('hz', lambda: np.exp(-((np.arange(H, dtype=np.float32) - hz) / 40) ** 2)[:, None, None])
    f = f + glow * REDF * 0.35 * ease(u / 0.8)
    sx = (u * 700) % 1600 - 300
    xx = cache('xx', lambda: np.arange(W, dtype=np.float32)[None, :, None])
    f = f + glow * np.exp(-((xx - sx) / 120) ** 2) * 0.35
    f = dust(f, t, 70, 7, 0.28, up=0.5)
    f = fade_in(f, t, T_BETA)
    f = title(f, T('РОЗРОБКА ЙДЕ ЗА ПЛАНОМ', 48, SILVER, 'oswald', 'Bold', 8), 540, 360, t, T_BETA + 0.2, rise=8, shadow=0.5)
    f = title(f, metal_text('AZOVSTAL DAYZ', 78, 'inter', 'Bold', 12), 540, 560, t, wt('незабаром') - 0.15, rise=14, shadow=0.7)
    tb = wt('бета-тестування') - 0.12
    if t >= tb:
        v = t - tb
        f = glow_disc(f, 540, 720, 380, REDF, 0.3 * math.exp(-v * 2.5))
        f = burst(f, t, tb, 540, 720, 60, 11)
    f = title(f, T('FIRST BETA TEST', 128, WHITE, tracking=6), 540, 715, t, tb, mode='slam')
    f = title(f, pill('ДАТУ ОГОЛОСИМО ЗГОДОМ', 44, (16, 18, 22, 235), WHITE, RED + (255,), 'oswald', 'Bold', 4, 34), 540, 880, t, wt('оголосити') - 0.1, mode='pop', shadow=0.6)
    return f


DC_CHIPS = [('ПРИЄДНУЙСЯ', 'приєднуйтесь', 320, 1030), ('ЗНАЙОМСТВА', 'знайомтеся', 720, 1030),
            ('НАПАРНИКИ', 'напарників', 320, 1135), ('ВАШІ ІДЕЇ', 'ідеями', 720, 1135)]
PROPS = [('prop_build', 650, 0.84), ('prop_events', 825, 0.92), ('prop_niko', 1045, 1.0)]


def scene_dc(t):
    u = t - T_DC
    f = grad_bg(BLUF, 1600, 0.10, REDF, 500, 0.05).copy()
    f = wall_bg(f, t, 0.08)
    f = dust(f, t, 50, 8, 0.2)
    f = fade_in(f, t, T_DC)
    part2 = ss(T_IDEA - 0.2, T_IDEA + 0.3, t)
    if part2 < 1:
        k1 = 1 - part2
        v = t - (T_DC + 0.1)
        if v > 0:
            f = glow_disc(f, 540, 520, 200, BLUF, (0.2 + 0.4 * math.exp(-v * 3)) * k1)
            f = over(f, dc_badge(190), 540, 520 - 30 * part2, min(1, v / 0.15) * k1, scale=0.6 + 0.4 * eob(v / 0.4), shadow=0.7)
        if k1 > 0.01:
            im = T('DISCORD-СПІЛЬНОТА', 92, WHITE, tracking=5)
            f = over(f, fit(im, 540, 760), 540, 760, ss(wt('discord-спільноту') - 0.2, wt('discord-спільноту'), t) * k1, shadow=0.7)
            f = over(f, metal_text('AZOVSTAL DAYZ', 56, 'inter', 'Bold', 14), 540, 860, ss(wt('discord-спільноту'), wt('discord-спільноту') + 0.3, t) * k1, shadow=0.5)
            for txt, w, x, y in DC_CHIPS:
                ta = wt(w) - 0.1
                if t < ta:
                    continue
                q = eob((t - ta) / 0.35)
                f = over(f, pill(txt, 40, (88, 101, 242, 235), WHITE, None, 'oswald', 'Bold', 3, 30), x, y, min(1, (t - ta) / 0.12) * k1, scale=0.7 + 0.3 * q, shadow=0.6)
    if t >= T_IDEA - 0.2:
        t_your = wt('ваша') - 0.15
        f = title(f, T('ВАШІ ПРОПОЗИЦІЇ', 104, WHITE, tracking=6), 540, 300, t, T_IDEA - 0.1, t_your, mode='rise')
        f = title(f, T('МИ РОЗГЛЯДАЄМО КОЖНУ', 60, RED, tracking=4), 540, 400, t, T_IDEA + 0.2, t_your, mode='rise')
        f = title(f, T('МОЖЛИВО, САМЕ ВАША ІДЕЯ', 68, WHITE, tracking=4), 540, 300, t, t_your, mode='rise')
        f = title(f, T('СТАНЕ ЧАСТИНОЮ СЕРВЕРА', 68, RED, tracking=4), 540, 395, t, wt('частиною') - 0.1, mode='rise')
        f = title(f, T('СПРАВЖНІ ПОСТИ · КАНАЛ «ПРОПОЗИЦІЇ» · DISCORD', 21, (160, 165, 172), 'inter', 'Bold', 3), 540, 458, t, T_IDEA + 0.3, rise=6, shadow=0.4)
        for i, (nm, y, s_) in enumerate(PROPS):
            ta = T_IDEA + 0.25 + i * 0.45
            if t < ta:
                continue
            q = eo((t - ta) / 0.45)
            front = i == 2
            im = card(nm, 820, border=(GOLD + (255,)) if front else None, glow=GOLD if front else None)
            dim = 1.0 if front else 0.88
            f = over(f, persp(im, (1 - q) * (8 if i % 2 else -8)), 540 + (1 - q) * (140 if i % 2 else -140), y + 4 * math.sin(t + i), q * dim, scale=s_ * (0.92 + 0.08 * q), shadow=0.9)
    return f


GIVE_N = 109   # real member count (welcome-bot message "Нас уже 109!", 11 Dec)


def scene_give(t):
    u = t - T_GIVE
    f = grad_bg(GOLDF, 650, 0.10, REDF, 1500, 0.12).copy()
    f = gold_dust(f, t, 0.35)
    f = fade_in(f, t, T_GIVE)
    t2 = wt('200') - 0.12
    tr = wt('розіграш') - 0.12
    f = title(f, T('КОЛИ НАС БУДЕ', 64, SILVER, tracking=8), 540, 300, t, T_GIVE + 0.1, rise=8, shadow=0.5)
    if t >= t2:
        v = t - t2
        f = glow_disc(f, 540, 500, 260, GOLDF, 0.15 + 0.35 * math.exp(-v * 3))
    f = title(f, metal_text('200', 300, tracking=4, tint=GTINT), 540, 500, t, t2, mode='slam', shadow=0.8)
    f = title(f, T('ВИЖИВАЛЬНИКІВ', 96, WHITE, tracking=6), 540, 690, t, t2 + 0.2, mode='rise')
    if t >= tr:
        f = burst(f, t, tr, 540, 840, 80, 17, col=(1.0, 0.85, 0.5))
        f = gold_rays(f, t, 540, 840, 0.06 * ss(tr, tr + 0.5, t))
    f = title(f, T('РОЗІГРАШ', 150, RED, tracking=8), 540, 840, t, tr, mode='slam')
    # honest progress bar: fills only to the real number
    tb = T_GIVE + 0.6
    if t >= tb:
        q = eo((t - tb) / 0.4)
        bx, by, bw, bh = 150, 1015, 700, 22
        f = bar(f, bx, by, bw, bh, (44, 46, 52), q)
        fillk = ease((t - tb - 0.2) / 1.6)
        n = int(round(GIVE_N * fillk))
        f = bar(f, bx, by, int(bw * GIVE_N / 200 * fillk), bh, GOLD, q)
        f = bar(f, bx + bw - 3, by - 8, 3, bh + 16, (230, 232, 236), q)
        f = over(f, T(f'{n} / 200', 44, WHITE, 'oswald', 'Bold', 3), 500, 1082, q, shadow=0.5)
        f = over(f, T('УЧАСНИКІВ DISCORD · СТАНОМ НА 11 ГРУДНЯ', 20, (160, 165, 172), 'inter', 'Bold', 3), 500, 1130, q, shadow=0.3)
    f = title(f, pill('УМОВИ ОГОЛОСИМО ЗГОДОМ', 38, (16, 18, 22, 235), WHITE, GOLD + (255,), 'oswald', 'Bold', 4, 30), 500, 1225, t, tr + 0.45, mode='pop', shadow=0.6)
    return f


def scene_fin(t):
    u = t - T_FIN
    T_LOGO = wt('azovstal', T_FIN) - 0.12
    lg = ss(T_LOGO, T_LOGO + 0.5, t)
    f = grad_bg(REDF, 1750, 0.18 + 0.1 * lg, GOLDF, 600, 0.03).copy()
    f = dust(f, t, 60, 9, 0.25)
    f = fade_in(f, t, T_FIN)
    f = title(f, T('ДЯКУЄМО,', 150, WHITE, tracking=8), 540, 310, t, wt('дякуємо', T_FIN) - 0.1, T_LOGO + 0.05, mode='slam')
    f = title(f, T('ЩО ВИ З НАМИ', 104, RED, tracking=6), 540, 450, t, wt('нами', T_FIN) - 0.35, T_LOGO + 0.05, mode='rise')
    f = hero(f, t, [(T_FIN, 'wave')], 540, 560, T_FIN + 0.05, T_LOGO + 0.3, enter='bottom', focus=0.3, bottom=H - 330, out_mode='fade')
    if t >= T_LOGO:
        v = t - T_LOGO
        f = glow_disc(f, 540, 560, 220, REDF, 0.25 * min(1, v / 0.4) + 0.4 * math.exp(-v * 4))
        f = burst(f, t, T_LOGO + 0.05, 540, 560, 60, 41)
        f = over(f, a_logo(250), 540, 560, min(1, v / 0.15), scale=1 + 0.35 * (1 - eo(v / 0.25)), shadow=0.8)
        f = title(f, T('ЦЕ ЛИШЕ', 104, WHITE, tracking=6), 540, 790, t, wt('лише', T_LOGO) - 0.25, mode='rise')
        f = title(f, T('ПОЧАТОК', 140, RED, tracking=8), 540, 915, t, wt('початок', T_LOGO) - 0.12, mode='slam')
        tw = VO_END + 0.1
        f = title(f, metal_text('AZOVSTAL DAYZ', 60, 'inter', 'Bold', 16), 540, 1040, t, tw, rise=8, shadow=0.5)
        f = title(f, dc_badge(84), 160, 1170, t, tw + 0.2, mode='pop', shadow=0.6)
        f = title(f, T('ПРИЄДНУЙСЯ ДО DISCORD', 44, WHITE, 'oswald', 'Bold', 3), 560, 1145, t, tw + 0.28, rise=6, shadow=0.5)
        f = title(f, T('Посилання в профілі', 36, (200, 204, 210), 'inter', 'SemiBold', 1), 560, 1200, t, tw + 0.36, rise=6, shadow=0.5)
    return f


FN = {'intro': scene_intro, 'pz': scene_pz, 'test': scene_test, 'thx': scene_thx, 'beta': scene_beta, 'dc': scene_dc,
      'give': scene_give, 'fin': scene_fin}
CAPY = {'intro': 1380, 'pz': 1420, 'test': 1420, 'thx': 1165, 'beta': 1300, 'dc': 1420, 'give': 1420, 'fin': 1420}

# ------------------------------------------------------------------ accents (read by audio13)
acc(0.1, 'hookhit'); acc(0.4, 'stamp'); acc(0.7, 'impact'); acc(1.05, 'shimmer')
acc(T_PZ, 'whoosh'); acc(T_PZ + 0.3, 'hit'); acc(T_PZ + 0.7, 'stamp'); acc(wt('інтегровано') - 0.2, 'click')
acc(T_SORRY, 'whoosh'); acc(T_SORRY + 0.8, 'notif')
acc(T_TEST, 'swipe'); acc(T_TEST + 0.05, 'impact')
for k_, ta_ in enumerate(ROW_T):
    acc(ta_, 'click'); acc(ta_ + 0.02, 'tick' if TEST_ROWS[k_][1] == 'chk' else 'soft')
acc(seg_start('d6') - 0.05, 'whoosh')
acc(T_THX, 'whoosh'); acc(T_THX + 0.05, 'soft')
_span = (seg_end('d8') - 0.8) - (T_THX + 0.5)
for i_ in range(len(THX_CARDS)):
    acc(T_THX + 0.5 + _span * i_ / (len(THX_CARDS) - 1), 'notif')
acc(wt('мотивує') - 0.1, 'impact')
acc(T_BETA, 'boom'); acc(wt('бета-тестування') - 0.12, 'drop'); acc(wt('оголосити') - 0.1, 'stamp')
acc(T_DC, 'whoosh'); acc(T_DC + 0.1, 'notif')
for txt_, w_, x_, y_ in DC_CHIPS:
    acc(wt(w_) - 0.1, 'click')
acc(T_IDEA - 0.2, 'swipe')
for i_ in range(3):
    acc(T_IDEA + 0.25 + i_ * 0.45, 'notif')
acc(T_GIVE, 'whoosh'); acc(wt('200') - 0.12, 'impact'); acc(wt('розіграш') - 0.12, 'reward'); acc(wt('розіграш') + 0.33, 'stamp')
acc(T_FIN, 'whoosh'); acc(wt('дякуємо', T_FIN) - 0.1, 'soft')
acc(wt('azovstal', T_FIN) - 0.12, 'logo'); acc(wt('початок', T_FIN) - 0.12, 'impact'); acc(VO_END + 0.15, 'shimmer')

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


FLASH = [(0.1, 0.3), (wt('бета-тестування') - 0.12, 0.22), (wt('розіграш') - 0.12, 0.18), (wt('azovstal', T_FIN) - 0.12, 0.25)]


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
    f = scanlines(f, 0.035)
    f = captions(f, t, CAPY[name])
    for tf, k in FLASH:
        if tf - 0.01 <= t < tf + 0.22:
            f = f + (1 - (t - tf) / 0.22) * k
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
