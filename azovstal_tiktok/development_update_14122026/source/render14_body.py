# ================================================================== DEVELOPMENT UPDATE 14.12 (video 14)
C14 = f"{WD}/assets/c14"
KS = 1320 / 921   # screenshot px per displayed px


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
        sc = 1 + 0.45 * (1 - eo(u / 0.2))
        return over(f, im, cx, cy, min(1, u / 0.08) * (a if t1 else 1), scale=sc, shadow=shadow)
    return over(f, im, cx, cy + (1 - a) * rise, a, blur=(1 - eo(u / 0.28)) * 6, shadow=shadow)


def fade_in(f, t, t0, d=0.35, floor=0.0):
    u = t - t0
    if u < d:
        k_ = floor + (1 - floor) * ease(u / d); f = f * k_ + BLACK * (1 - k_)
    return f


def glitch(f, t, t0, dur=0.28, k=1.0, seed=0):
    """restrained glitch: RGB split + a few horizontal slice offsets, decaying."""
    u = t - t0
    if u < 0 or u > dur:
        return f
    e = (1 - u / dur) * k
    r = np.random.default_rng(seed + int(u * 60))
    out = f.copy()
    sh = int(10 * e)
    if sh:
        out[..., 0] = np.roll(f[..., 0], sh, 1)
        out[..., 2] = np.roll(f[..., 2], -sh, 1)
    for _ in range(int(5 * e) + 1):
        y0 = int(r.uniform(250, 1450)); hgt = int(r.uniform(8, 50))
        out[y0:y0 + hgt] = np.roll(out[y0:y0 + hgt], int(r.uniform(-40, 40) * e), 1)
    return out


# ------------------------------------------------------------------ real PROJECT ZERO recording (1280x640 monitor crop)
SEGV = {'A': (f"{C14}/pzA", 451), 'B': (f"{C14}/pzB", 271), 'C': (f"{C14}/pzC", 270)}
VW, VH = 900, 450


def vid(seg, sec):
    d, n = SEGV[seg]
    idx = int(cl(sec * 30, 0, n - 1)) + 1
    key = ('v', seg, idx)
    if key not in _C:
        old = [k for k in list(_C) if isinstance(k, tuple) and k[0] == 'v']
        if len(old) > 8:
            for k in old:
                del _C[k]
        im = Image.open(f"{d}/{idx:04d}.jpg").convert('RGB')
        big = np.asarray(im.resize((VW, VH), Image.LANCZOS), np.float32) / 255
        bg = im.resize((160, 80), Image.BILINEAR).filter(ImageFilter.GaussianBlur(4)).resize((W * 2, W), Image.BILINEAR)
        bg = np.asarray(bg.crop((W // 2, 0, W // 2 + W, W)).resize((W, H), Image.BILINEAR), np.float32) / 255
        _C[key] = (big, bg)
    return _C[key]


def vid_panel(a, zoom=1.0):
    rgba = np.concatenate([a * 255, np.full((VH, VW, 1), 255, np.float32)], -1)
    m = cache('vmask', lambda: np.asarray(_rr_mask(VW, VH, 20), np.float32)[..., None] / 255)
    rgba[..., 3:4] *= m
    im = Image.fromarray(rgba.clip(0, 255).astype(np.uint8), 'RGBA')
    ImageDraw.Draw(im).rounded_rectangle([0, 0, VW - 1, VH - 1], 20, outline=(255, 255, 255, 60), width=2)
    return padim(im, 40)


def _rr_mask(w, h, r):
    m = Image.new('L', (w * 3, h * 3), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, w * 3 - 1, h * 3 - 1], r * 3, fill=255)
    return m.resize((w, h), Image.LANCZOS)


def footage(f, t, seg, sec, cy, label_t0, op=1.0):
    big, bg = vid(seg, sec)
    f = f * (1 - 0.55 * op) + bg * 0.55 * op * 0.45
    f = over(f, vid_panel(big), 540, cy, op, shadow=0.9)
    if t >= label_t0:
        f = title(f, pill('РЕАЛЬНИЙ ЗАПИС  ·  PROJECT ZERO В DAYZ', 22, (16, 18, 22, 225), (220, 223, 228), RED + (255,), 'inter', 'Bold', 3), 540, cy + VH / 2 + 34, t, label_t0, rise=6, shadow=0.4)
    return f


# ------------------------------------------------------------------ screenshot of the TikTok profile (faces in thumbnails blurred)
PROF = None
BLOCKED = [(615, 757, 921, 1163), (0, 1165, 305, 1570)]   # displayed-px boxes of the two blocked posts
PW_, PH_ = 760, 1000


def prof_view(box, frame_k, t):
    """render screenshot region `box` (screenshot px) into a PW_xPH_ panel, with red frames around blocked posts."""
    global PROF
    if PROF is None:
        PROF = Image.open(f"{C14}/cards/profile_blur.png").convert('RGB')
    x0, y0, x1, y1 = box
    im = PROF.crop((int(x0), int(y0), int(x1), int(y1))).resize((PW_, PH_), Image.LANCZOS).convert('RGBA')
    sx, sy = PW_ / (x1 - x0), PH_ / (y1 - y0)
    if frame_k > 0:
        lay = Image.new('RGBA', im.size, (0, 0, 0, 0)); d = ImageDraw.Draw(lay)
        for j, (a, b, c, e) in enumerate(BLOCKED):
            k = cl(frame_k * 2 - j * 0.6)
            if k <= 0:
                continue
            X0, Y0 = (a * KS - x0) * sx, (b * KS - y0) * sy
            X1, Y1 = (c * KS - x0) * sx, (e * KS - y0) * sy
            puls = 0.75 + 0.25 * math.sin(t * 6 + j)
            wdt = max(4, int(7 * (sx / 0.66)))
            d.rectangle([X0 + 4, Y0 + 4, X1 - 4, Y1 - 4], outline=RED + (int(255 * k * puls),), width=wdt)
        g = lay.filter(ImageFilter.GaussianBlur(10))
        im.alpha_composite(g); im.alpha_composite(lay)
    m = cache('pmask', lambda: _rr_mask(PW_, PH_, 30))
    im.putalpha(Image.fromarray((np.asarray(m, np.float32) * np.asarray(im.getchannel('A'), np.float32) / 255).astype(np.uint8)))
    ImageDraw.Draw(im).rounded_rectangle([0, 0, PW_ - 1, PH_ - 1], 30, outline=(255, 255, 255, 60), width=3)
    return padim(im, 40)


def lerp_box(a, b, u):
    return tuple(a[i] + (b[i] - a[i]) * u for i in range(4))


def _box(cx, cy, w):
    h = w * PH_ / PW_
    return (cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2)


BOX_FULL = _box(660, 1260, 1320)
BOX_A = _box(1020, 1390, 600)      # blocked post #1 (right column)
BOX_B = _box(300, 1960, 600)       # blocked post #2 (left column)


# ------------------------------------------------------------------ scenes
SCENES = [('intro', 0.0, T_BLK), ('blk', T_BLK, T_STOP), ('stop', T_STOP, T_PZ), ('pz', T_PZ, T_QUAL), ('qual', T_QUAL, T_FIN), ('fin', T_FIN, DUR + 1)]


def scene_intro(t):
    f = grad_bg(REDF, 1500, 0.14).copy()
    f = dust(f, t, 40, 2, 0.18)
    v = t - 0.15
    if v >= 0:
        f = glow_disc(f, 540, 560, 200, REDF, 0.2 * min(1, v / 0.4) + 0.4 * math.exp(-v * 4))
        f = over(f, a_logo(200), 540, 560, min(1, v / 0.15), scale=1 + 0.25 * (1 - eo(v / 0.3)), shadow=0.8)
    tb = wt('блокувати') - 0.1
    f = title(f, T('НАШІ ВІДЕО', 120, WHITE, tracking=8), 540, 830, t, seg_start('e1') - 0.05, mode='rise')
    f = title(f, T('БЛОКУЮТЬ', 160, RED, tracking=10), 540, 980, t, tb, mode='slam')
    f = glitch(f, t, 0.15, 0.3, 1.0, 1)
    f = glitch(f, t, tb, 0.3, 0.8, 2)
    return f


def scene_blk(t):
    u = t - T_BLK
    f = grad_bg(REDF, 1600, 0.12).copy()
    f = dust(f, t, 30, 3, 0.15)
    z1 = ease((u - 1.4) / 1.3)
    z2 = ease((u - 3.0) / 1.2)
    box = lerp_box(lerp_box(BOX_FULL, BOX_A, z1), BOX_B, z2)
    pan = prof_view(box, ss(T_BLK + 0.6, T_BLK + 1.3, t), t)
    p = eo(u / 0.5)
    f = over(f, pan, 540, 790 + (1 - p) * 60, p, scale=0.94 + 0.06 * p, shadow=0.9)
    f = title(f, pill('ОФІЦІЙНИЙ TIKTOK  ·  ЗАБЛОКОВАНІ ПУБЛІКАЦІЇ', 24, (16, 18, 22, 230), WHITE, RED + (255,), 'inter', 'Bold', 3), 540, 1318, t, T_BLK + 0.8, rise=6, shadow=0.5)
    f = fade_in(f, t, T_BLK, 0.3)
    return f


def scene_stop(t):
    u = t - T_STOP
    f = grad_bg(REDF, 1700, 0.06 + 0.12 * ss(T_STOP + 0.8, T_STOP + 1.6, t)).copy()
    f = dust(f, t, 50, 4, 0.2 * ss(T_STOP + 0.8, T_STOP + 2, t))
    ts = seg_start('e3') - 0.1
    tz = wt('зупинить') - 0.1
    t_cont = seg_start('e4', 1) - 0.1
    f = title(f, T('НАС ЦЕ', 140, WHITE, tracking=10), 540, 760, t, ts, mode='slam')
    f = title(f, T('НЕ ЗУПИНИТЬ', 150, RED, tracking=8), 540, 920, t, tz, mode='slam')
    if t > tz + 0.2:
        w = int(420 * eo((t - tz - 0.2) / 0.5)); f = bar(f, 540 - w // 2, 1020, w, 6, RED)
    f = title(f, metal_text('МИ ПРОДОВЖУЄМО СТВОРЮВАТИ AZOVSTAL', 40, 'inter', 'Bold', 6), 540, 1090, t, t_cont, rise=10, shadow=0.5)
    if u < 0.6:
        f = f * (0.18 + 0.82 * ease(u / 0.6))
    f = glitch(f, t, tz, 0.25, 0.7, 3)
    return f


PZ_TXT = [('БІЛЬШЕ НЕ КОНЦЕПТ.', 'концепт'), ('ІНТЕГРОВАНО В DAYZ.', 'інтегрованого'), ('ЕТАП ІГРОВИХ ТЕСТІВ.', None)]


def scene_pz(t):
    u = t - T_PZ
    f = grad_bg(REDF, 1650, 0.10).copy()
    f = footage(f, t, 'A', u + 0.3, 760, T_PZ + 1.0, eo(u / 0.6))
    f = title(f, metal_text('PROJECT ZERO', 116, tracking=10), 540, 335, t, T_PZ + 0.2, mode='slam', shadow=0.8)
    f = title(f, T('AZOVSTAL DAYZ  ·  ЕКРАН ЗАВАНТАЖЕННЯ', 24, (170, 176, 184), 'inter', 'Bold', 5), 540, 425, t, T_PZ + 0.45, rise=6, shadow=0.4)
    times = [wt('концепт') - 0.15, wt('інтегрованого') - 0.1, seg_start('e6') - 0.1]
    for k, (txt, _) in enumerate(PZ_TXT):
        t0 = times[k]; t1 = times[k + 1] if k + 1 < len(times) else None
        f = title(f, T(txt, 82, RED if k == 1 else WHITE, tracking=5), 540, 1150, t, t0, t1, mode='rise', shadow=0.7)
    f = fade_in(f, t, T_PZ, 0.4)
    return f


def scene_qual(t):
    u = t - T_QUAL
    f = grad_bg(REDF, 1650, 0.10).copy()
    # continue the real recording: segment B, then crossfade into segment C
    xf = ss(T_QUAL + 3.0, T_QUAL + 3.8, t)
    big_b, bg_b = vid('B', 0.5 + u)
    big_c, bg_c = vid('C', max(0, u - 3.0) + 0.5)
    big = big_b * (1 - xf) + big_c * xf
    bg = bg_b * (1 - xf) + bg_c * xf
    zm = 1.0 + 0.05 * ease(u / 5)
    f = f * 0.45 + bg * 0.55 * 0.45
    f = over(f, vid_panel(big), 540, 760, 1.0, scale=zm, shadow=0.9)
    f = title(f, metal_text('PROJECT ZERO', 116, tracking=10), 540, 335, t, -1, mode='rise', shadow=0.8)
    f = title(f, T('ЯКІСТЬ ПОТРЕБУЄ', 84, WHITE, tracking=5), 540, 1130, t, T_QUAL + 0.45, mode='rise')
    f = title(f, T('ЧАСУ.', 110, RED, tracking=8), 540, 1240, t, wt('днів') - 0.25, mode='slam')
    f = title(f, pill('ЕТАП ІГРОВИХ ТЕСТІВ', 26, (16, 18, 22, 230), (220, 223, 228), RED + (255,), 'inter', 'Bold', 3), 540, 1034, t, T_QUAL + 0.2, rise=6, shadow=0.4)
    return f


def scene_fin(t):
    u = t - T_FIN
    T_LOGO = wt('azovstal', T_FIN) - 0.12
    f = grad_bg(REDF, 1750, 0.16 + 0.1 * ss(T_LOGO, T_LOGO + 0.5, t)).copy()
    big, bg = vid('C', 8.5)
    f = f * 0.85 + bg * 0.15 * 0.5
    f = dust(f, t, 60, 9, 0.25)
    v = t - (T_FIN + 0.15)
    if v >= 0:
        f = glow_disc(f, 540, 470, 200, REDF, 0.2 * min(1, v / 0.4) + 0.35 * math.exp(-v * 4))
        sc = 1 + 0.2 * (1 - eo(v / 0.3)) + (0.12 * math.exp(-(t - T_LOGO) * 6) if t >= T_LOGO else 0)
        f = over(f, a_logo(210), 540, 470, min(1, v / 0.2), scale=sc, shadow=0.8)
    if t >= T_LOGO:
        f = burst(f, t, T_LOGO, 540, 470, 60, 41)
    tj = seg_start('e9') - 0.15
    f = title(f, T('ДЯКУЄМО', 130, WHITE, tracking=8), 540, 700, t, wt('дякуємо') - 0.1, tj, mode='slam')
    f = title(f, T('ЗА ПІДТРИМКУ.', 92, RED, tracking=6), 540, 830, t, wt('підтримує') - 0.25, tj, mode='rise')
    # Discord call to action
    f = title(f, dc_badge(110), 540, 700, t, tj, T_LOGO, mode='slam', shadow=0.6)
    f = title(f, T('ПРИЄДНУЙСЯ ДО DISCORD.', 74, WHITE, tracking=4), 540, 840, t, tj + 0.1, T_LOGO, mode='rise')
    f = title(f, T('ПОСИЛАННЯ В ПРОФІЛІ.', 46, (200, 204, 210), 'oswald', 'Bold', 4), 540, 925, t, tj + 0.4, T_LOGO, mode='rise')
    # final
    f = title(f, T('AZOVSTAL —', 104, WHITE, tracking=8), 540, 705, t, T_LOGO, mode='slam')
    f = title(f, T('МИ ТІЛЬКИ', 104, WHITE, tracking=6), 540, 830, t, wt('тільки', T_LOGO) - 0.15, mode='rise')
    f = title(f, T('ПОЧИНАЄМО', 132, RED, tracking=8), 540, 960, t, wt('починаємо', T_LOGO) - 0.12, mode='slam')
    tw = VO_END + 0.2
    f = title(f, dc_badge(76), 190, 1110, t, tw, rise=8, shadow=0.6)
    f = title(f, T('ПРИЄДНУЙСЯ ДО DISCORD', 42, WHITE, 'oswald', 'Bold', 3), 565, 1090, t, tw + 0.08, rise=6, shadow=0.5)
    f = title(f, T('Посилання в профілі', 34, (200, 204, 210), 'inter', 'SemiBold', 1), 565, 1140, t, tw + 0.16, rise=6, shadow=0.5)
    f = fade_in(f, t, T_FIN, 0.4)
    f = glitch(f, t, T_LOGO, 0.22, 0.6, 4)
    return f


FN = {'intro': scene_intro, 'blk': scene_blk, 'stop': scene_stop, 'pz': scene_pz, 'qual': scene_qual, 'fin': scene_fin}
CAPY = {'intro': 1380, 'blk': 1410, 'stop': 1380, 'pz': 1390, 'qual': 1400, 'fin': 1380}
CAPY_BLK = 1380

# ------------------------------------------------------------------ accents (read by audio14)
acc(0.15, 'hookhit'); acc(wt('блокувати') - 0.1, 'stamp')
acc(T_BLK, 'whoosh'); acc(T_BLK + 0.6, 'click'); acc(T_BLK + 1.0, 'click'); acc(T_BLK + 1.4, 'swipe'); acc(T_BLK + 3.0, 'swipe')
acc(seg_start('e3') - 0.1, 'impact'); acc(wt('зупинить') - 0.1, 'drop')
acc(seg_start('e4', 1) - 0.1, 'shimmer')
acc(T_PZ, 'boom'); acc(T_PZ + 0.2, 'stamp')
acc(wt('концепт') - 0.15, 'hit'); acc(wt('інтегрованого') - 0.1, 'hit'); acc(seg_start('e6') - 0.1, 'soft')
acc(T_QUAL, 'whoosh'); acc(wt('днів') - 0.25, 'impact')
acc(T_FIN, 'whoosh'); acc(wt('дякуємо') - 0.1, 'soft'); acc(seg_start('e9') - 0.15, 'notif')
acc(wt('azovstal', T_FIN) - 0.12, 'logo'); acc(wt('починаємо', T_FIN) - 0.12, 'impact'); acc(VO_END + 0.2, 'shimmer')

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
        sc = min(0.8, CAP_W / tot)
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


FLASH = [(0.15, 0.25), (wt('зупинить') - 0.1, 0.2), (T_PZ + 0.2, 0.12), (wt('azovstal', T_FIN) - 0.12, 0.22)]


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
    for tf, k in FLASH:
        if tf - 0.01 <= t < tf + 0.2:
            f = f + (1 - (t - tf) / 0.2) * k
    f = f + GRAIN[i % 8] * 0.014
    if t < 0.1:
        f = f * ss(0, 0.1, t)
    if t > DUR - 0.5:
        f = f * (1 - ss(DUR - 0.5, DUR, t)) + BLACK * ss(DUR - 0.5, DUR, t)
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
