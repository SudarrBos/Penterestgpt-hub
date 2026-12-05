import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import *
from scenes import *
import render3 as R3
from render3 import text_img, over, logo_frame, appear, get, GRADES, _C
from timeline4 import *

WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out4"
XF = 0.25

SCHED = [
    ('hook', 0.0, 4.75), ('intro_mock', 4.75, 8.0), ('menu_mock', 8.0, 11.0),
    ('dev_ui', 11.0, 12.9), ('dev_build', 12.9, 14.4), ('dev_lock', 14.4, T_VANILLA),
    ('vanilla', T_VANILLA, T_NOTRADER), ('notrader', T_NOTRADER, T_PVP), ('pvp', T_PVP, 24.1),
    ('march', 24.1, 27.7), ('fire', 27.7, T_FINAL), ('final', T_FINAL, DUR + 0.1),
]
HARD = {'dev_ui', 'dev_build', 'dev_lock', 'intro_mock', 'menu_mock', 'vanilla', 'notrader', 'pvp', 'march', 'final'}
HITS = [4.75, 8.0, 11.0, 12.9, 14.4, T_VANILLA, T_NOTRADER, T_PVP, 24.1, T_IMPACT]
GEN = {'hook', 'vanilla', 'notrader', 'pvp', 'march', 'fire'}   # generated "game-like" shots

GRADES = dict(GRADES)
GRADES.update({'hook': dict(sat=0.6, contrast=0.24, exposure=1.0), 'vanilla': dict(sat=0.65, contrast=0.24, exposure=0.95),
               'notrader': dict(sat=0.6, contrast=0.22, exposure=0.95), 'pvp': dict(sat=0.85, contrast=0.25, exposure=0.95)})


# ------------------------------------------------------------------ mock UI screens
SX0, SY0, SW, SH = 70, 470, 940, 529


def _menu_bg():
    if 'menubg' not in _C:
        f = grade(get('indus3').render(3.0, pan_speed=0, zoom0=1.0), **GRADES['indus'])
        im = Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).crop((0, 520, 1080, 1128)).resize((1100, 619), Image.LANCZOS)
        _C['menubg'] = im
    return _C['menubg']


def intro_screen(lt):
    im = Image.new('RGB', (SW, SH), (8, 9, 11))
    a = np.asarray(im, np.float32) / 255
    # faint vignette glow
    yy, xx = np.mgrid[0:SH, 0:SW].astype(np.float32)
    g = np.exp(-(((xx - SW / 2) / 380) ** 2 + ((yy - SH / 2) / 240) ** 2))
    a = a + g[..., None] * GRAPHITE * 1.5 * ss(0.0, 1.0, lt)
    im = Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8))
    la = ease_out((lt - 0.15) / 0.9)
    su = (lt - 1.0) / 0.9 if 1.0 <= lt <= 1.9 else None
    lg = logo_frame(190, su)
    if la > 0:
        al = lg.split()[3].point(lambda v: int(v * la))
        lg.putalpha(al)
        im.paste(lg, (SW // 2 - lg.width // 2, 120 - int(10 * (1 - la))), lg)
    d = ImageDraw.Draw(im)
    b = ease_out((lt - 0.9) / 0.6)
    if b > 0:
        t1 = text_img('AZOVSTAL', 'oswald', 46, 'SemiBold', 22)
        t1 = t1.copy(); t1.putalpha(t1.split()[3].point(lambda v: int(v * b)))
        im.paste(t1, (SW // 2 - t1.width // 2, 330), t1)
        w = int(160 * b)
        d.rectangle([SW // 2 - w, 412, SW // 2 + w, 414], fill=CRIMSON_T)
    if lt > 1.9:
        blink = 0.35 + 0.65 * (0.5 + 0.5 * math.cos((lt - 1.9) * 5.0))
        t2 = text_img('НАТИСНІТЬ БУДЬ-ЯКУ КЛАВІШУ', 'inter', 20, 'Medium', 6, (170, 176, 182))
        t2 = t2.copy(); t2.putalpha(t2.split()[3].point(lambda v: int(v * blink)))
        im.paste(t2, (SW // 2 - t2.width // 2, 440), t2)
    return im


MENU = ['ГРАТИ', 'СЕРВЕР', 'ПЕРСОНАЖ', 'НАЛАШТУВАННЯ', 'ВИХІД']


def menu_screen(lt):
    bg = _menu_bg()
    ox = int(80 * lt / 3.0)
    im = bg.crop((ox, 0, ox + SW, SH)).copy()
    a = np.asarray(im, np.float32) / 255
    xx = np.arange(SW, dtype=np.float32)[None, :, None]
    a = a * (0.35 + 0.65 * smoothstep(120, 640, xx))
    im = Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8))
    d = ImageDraw.Draw(im)
    lg = logo_frame(70)
    im.paste(lg, (56, 46), lg)
    tt = text_img('AZOVSTAL DAYZ', 'oswald', 30, 'SemiBold', 8)
    im.paste(tt, (130 - 30, 60), tt)
    # hover target over time
    hv = 0 if lt < 1.1 else (3 if lt < 2.2 else 0)
    hy = 180 + hv * 58
    for i, m in enumerate(MENU):
        a_i = ease_out((lt - 0.1 - i * 0.07) / 0.35)
        if a_i <= 0:
            continue
        y = 160 + i * 58
        col = STEEL_T if i == hv else (150, 156, 162)
        if i == hv:
            d.rectangle([56, y + 6, 60, y + 46], fill=CRIMSON_T)
            d.rectangle([60, y + 6, 330, y + 46], fill=(40, 14, 20))
        ti = text_img(m, 'oswald', 30, 'Medium' if i != hv else 'SemiBold', 4, col, pad=4)
        ti = ti.copy(); ti.putalpha(ti.split()[3].point(lambda v: int(v * a_i)))
        im.paste(ti, (78 - int(14 * (1 - a_i)), y + 4), ti)
    # server card
    ca = ease_out((lt - 0.6) / 0.5)
    if ca > 0:
        x0, y0 = SW - 330, SH - 150
        ov = Image.new('RGBA', (SW, SH), (0, 0, 0, 0))
        od = ImageDraw.Draw(ov)
        od.rectangle([x0, y0, SW - 40, SH - 40], fill=(12, 13, 16, int(215 * ca)), outline=(217, 221, 224, int(60 * ca)))
        od.rectangle([x0, y0, x0 + 3, SH - 40], fill=CRIMSON_T + (int(255 * ca),))
        im.paste(ov, (0, 0), ov)
        for k, (s, sz, var, col) in enumerate([('AZOVSTAL · VANILLA+', 24, 'SemiBold', STEEL_T), ('PVP  ·  БЕЗ ТРЕЙДЕРІВ', 18, 'Medium', (170, 176, 182)),
                                              ('СТАТУС: У РОЗРОБЦІ', 18, 'SemiBold', CRIMSON_T)]):
            ti = text_img(s, 'inter', sz, var, 2, col, pad=4)
            im.paste(ti, (x0 + 20, y0 + 16 + k * 30), ti)
    # cursor
    cy_ = 180 + 0 * 58 if lt < 1.0 else (180 + 3 * 58 if lt < 2.1 else 180)
    k = ss(0.9, 1.15, lt) - ss(2.0, 2.25, lt)
    cx, cy = 250 + 40 * math.sin(lt * 0.8), 205 + k * 3 * 58
    if lt > 2.4:
        cy = 205
    pts = [(cx, cy), (cx, cy + 26), (cx + 7, cy + 20), (cx + 12, cy + 31), (cx + 16, cy + 29), (cx + 11, cy + 18), (cx + 19, cy + 18)]
    d.polygon(pts, fill=(235, 236, 238), outline=(10, 10, 10))
    if 2.45 < lt < 2.8:  # click ripple
        r = (lt - 2.45) * 120
        d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=CRIMSON_T, width=2)
    return im


def mock_frame(t, kind, lt):
    f = get('dev').render(t, 'ui', -10)  # base grid (lt<0 -> nothing drawn)
    f = f * 0.85
    scr = intro_screen(lt) if kind == 'intro' else menu_screen(lt)
    sc = 1.0 + 0.035 * lt / 3.3
    pop = ease_out(lt / 0.35)
    sc *= 0.94 + 0.06 * pop
    w, h = int(SW * sc), int(SH * sc)
    sim = scr.resize((w, h), Image.BILINEAR)
    a = np.asarray(sim, np.float32) / 255
    cx, cy = W // 2, SY0 + SH // 2
    x0, y0 = cx - w // 2, cy - h // 2
    # glow behind screen
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    gl = np.exp(-(((xx - cx) / (w * 0.62)) ** 2 + ((yy - cy) / (h * 0.75)) ** 2)) * 0.10
    gl = np.asarray(Image.fromarray(gl, 'F').resize((W, H), Image.BILINEAR), np.float32)
    f = f + gl[..., None] * (STEEL * 0.6 + CRIMSON * 0.4)
    # bezel
    f[y0 - 10:y0 + h + 10, x0 - 10:x0 + w + 10] = hexf('#0a0b0d')
    f[y0 - 10:y0 - 8, x0 - 10:x0 + w + 10] = STEEL * 0.35
    f[y0:y0 + h, x0:x0 + w] = a * pop + f[y0:y0 + h, x0:x0 + w] * (1 - pop)
    # scanline sheen
    sh = ((np.arange(h) // 3) % 2).astype(np.float32)[:, None, None] * 0.025
    f[y0:y0 + h, x0:x0 + w] *= 1 - sh
    # stand
    f[y0 + h + 10:y0 + h + 60, cx - 30:cx + 30] = hexf('#0d0e11')
    f[y0 + h + 60:y0 + h + 70, cx - 160:cx + 160] = hexf('#121317')
    return f


def render_scene(name, t, lt):
    if name == 'hook':
        f = get('A').render(lt + 0.4)
        return f
    if name == 'intro_mock':
        return mock_frame(t, 'intro', lt)
    if name == 'menu_mock':
        return mock_frame(t, 'menu', lt)
    if name.startswith('dev_'):
        return get('dev').render(t, name[4:], lt)
    if name == 'vanilla':
        return get('indus3').render(lt + 1, pan_speed=-24, zoom0=1.06)
    if name == 'notrader':
        return get('town').render(lt + 1, pan=-36, zoom=1.06)
    if name == 'pvp':
        return get('pvp_b').render(lt, pan=20, zoom=1.15, pvp=True)
    if name == 'march':
        sc = get('march'); sc.helmet = True
        return sc.render(lt, walk=True, pan=-30, fig_x0=200, fig_speed=95, fig_h=420, fig_y=1560)
    if name == 'fire':
        return get('fire').render(lt + 1)
    if name == 'final':
        return np.broadcast_to(GRAPHITE, (H, W, 3)).copy()


# ------------------------------------------------------------------ hero presenter
HERO_SC = 1.55
HERO_X = 740
_H = {}


def hero_img(pose):
    if pose not in _H:
        im = Image.open(f"{WD}/assets/hero/{pose}.png").convert('RGBA')
        w, h = int(im.width * HERO_SC), int(im.height * HERO_SC)
        im = im.resize((w, h), Image.LANCZOS).filter(ImageFilter.UnsharpMask(1.6, 60, 2))
        a = np.asarray(im, np.float32) / 255
        # light grade to sit in the cold world
        rgb = a[..., :3]
        lum = rgb.mean(-1, keepdims=True)
        rgb = lum + (rgb - lum) * 0.82
        rgb = rgb * 0.93 + np.array([0.0, 0.004, 0.012])
        # rim light from top-left (steel) and right (crimson, subtle)
        al = a[..., 3]
        sh_l = al - np.roll(np.roll(al, 4, 1), 3, 0)
        sh_r = al - np.roll(al, -5, 1)
        rgb = rgb + np.clip(sh_l, 0, 1)[..., None] * STEEL * 0.22 + np.clip(sh_r, 0, 1)[..., None] * CRIMSON * 0.30
        a[..., :3] = np.clip(rgb, 0, 1)
        ys, xs = np.nonzero(al[:int(150 * HERO_SC)] > 0.5)
        headx = xs.mean()
        sm = gaussian_filter(al, 18)
        _H[pose] = (a, headx, sm)
    return _H[pose]


VENV = None


def voice_env():
    global VENV
    if VENV is None:
        from scipy.io import wavfile
        n = int(DUR * FPS) + 2
        e = np.zeros(n)
        for c, at in VOICE:
            sr, x = wavfile.read(f"{WD}/tts4/{c}.wav")
            x = x.astype(np.float32)
            if x.ndim > 1:
                x = x.mean(1)
            x /= 32768.0 if np.abs(x).max() > 2 else 1.0
            hop = sr // FPS
            for k in range(len(x) // hop):
                i = int(round(at * FPS)) + k
                if i < n:
                    e[i] = max(e[i], np.sqrt((x[k * hop:(k + 1) * hop] ** 2).mean()))
        e = e / (e.max() + 1e-6)
        e = gaussian_filter(e, 0.8)
        VENV = np.clip(e * 1.6, 0, 1)
    return VENV


def pose_at(t):
    cur, t0, prev = None, 0.0, None
    for ts, p in POSES:
        if t >= ts:
            prev, cur, t0 = cur, p, ts
    return cur, t0, prev


def hero(f, t, i):
    if t < HERO_IN:
        return f
    pose, t0, prev = pose_at(t)
    ve = voice_env()[min(i, len(voice_env()) - 1)]
    if pose is None:
        # exit animation of previous pose
        k = ss(t0, t0 + 0.3, t)
        if k >= 1 or prev is None:
            return f
        pose, yoff = prev, 700 * k ** 2
        enter = 1.0
    else:
        enter_t = max(t0, HERO_IN)
        x = (t - enter_t) / 0.55
        if prev is None:
            enter = 1 - (1 - min(1, x)) ** 3
            ov = math.sin(min(1, x) * math.pi) * 0.06
            yoff = 650 * (1 - enter) - 30 * ov * 10
        else:
            yoff = 0.0
    a, headx, sm = hero_img(pose)
    pop = 0.0
    if prev is not None and t0 > HERO_IN and pose_at(t)[0] is not None:
        pop = math.exp(-(t - t0) * 11) * 0.055
    breath = 5 * math.sin(2 * math.pi * 0.28 * t)
    scale = 1.0 + pop + 0.012 * ve
    h, w = a.shape[:2]
    if abs(scale - 1) > 0.002:
        im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA').resize((int(w * scale), int(h * scale)), Image.BILINEAR)
        a2 = np.asarray(im, np.float32) / 255
        sm2 = np.asarray(Image.fromarray(sm.astype(np.float32), 'F').resize((im.width, im.height), Image.BILINEAR), np.float32)
        hx = headx * scale
    else:
        a2, sm2, hx = a, sm, headx
    h2, w2 = a2.shape[:2]
    x0 = int(HERO_X - hx)
    y0 = int(H + 30 - h2 + yoff + breath - 10 * ve)
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(W, x0 + w2), min(H, y0 + h2)
    if xb <= xa or yb <= ya:
        return f
    sub = a2[ya - y0:yb - y0, xa - x0:xb - x0]
    shd = sm2[ya - y0:yb - y0, xa - x0:xb - x0, None]
    f[ya:yb, xa:xb] *= 1 - 0.55 * np.clip(shd * 1.4, 0, 1)
    al = sub[..., 3:4]
    f[ya:yb, xa:xb] = f[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
    # previous pose quick cross-dissolve (0.08s) is skipped: pop sells the switch
    return f


# ------------------------------------------------------------------ captions (word-by-word)
CAP_SIZE = 86


def cap_word(w, hot):
    return text_img(w.upper(), 'oswald', CAP_SIZE, 'Bold', 2, CRIMSON_T if hot else STEEL_T, pad=10)


def captions(f, t, y):
    for ch in CHUNKS:
        a0, a1 = ch[0][0], ch[-1][1]
        nxt = [c for c in CHUNKS if c[0][0] > a0]
        end = min(a1 + 0.35, nxt[0][0][0]) if nxt else a1 + 0.35
        if not (a0 - 0.05 <= t < end):
            continue
        ims = [cap_word(w, False) for _, _, w in ch]
        gap = 14
        tot = sum(im.width for im in ims) + gap * (len(ims) - 1)
        sc = min(1.0, 980 / tot)
        p = ease_out((t - a0 + 0.05) / 0.14)
        sc *= 0.86 + 0.14 * p
        x = W / 2 - tot * sc / 2
        for (wa, wb, w), im in zip(ch, ims):
            ww = im.width * sc
            cur = wa <= t < wb + 0.04
            spoken = t >= wa
            hot = w in HOT
            if cur:
                # crimson box behind active word
                bx0, bx1 = int(x + 4 * sc), int(x + ww - 4 * sc)
                by0, by1 = int(y - 50 * sc), int(y + 58 * sc)
                kk = ease_out((t - wa) / 0.08)
                col = CRIMSON if not hot else STEEL
                f[max(0, by0):by1, max(0, bx0):bx1] = f[max(0, by0):by1, max(0, bx0):bx1] * (1 - 0.92 * kk) + col * 0.92 * kk
                img = cap_word(w, False) if not hot else text_img(w.upper(), 'oswald', CAP_SIZE, 'Bold', 2, (16, 17, 20), pad=10)
                f = over(f, img, x + ww / 2, y, p, scale=sc * (1.0 + 0.06 * math.exp(-(t - wa) * 14)), shadow=0.0)
            else:
                img = cap_word(w, hot and spoken)
                f = over(f, img, x + ww / 2, y, p * (1.0 if spoken else 0.55), scale=sc, shadow=0.9)
            x += ww + gap * sc
    return f


# ------------------------------------------------------------------ overlays
def big_title(f, t, t0, t1, word, sub, y=600, col=STEEL_T, size=210):
    if not (t0 - 0.02 <= t < t1):
        return f
    lt = t - t0
    a = ease_out(lt / 0.22) * (1 - ss(t1 - 0.2, t1, t))
    sc = 1.0 + 0.35 * (1 - ease_out(lt / 0.25)) + 0.03 * lt
    im = text_img(word, 'oswald', size, 'Bold', 6, col)
    # chromatic split during the first 0.2s
    k = math.exp(-lt * 12)
    if k > 0.05:
        f = over(f, text_img(word, 'oswald', size, 'Bold', 6, (255, 40, 60)), W / 2 - 14 * k, y, a * 0.7 * k, scale=sc, add=True)
        f = over(f, text_img(word, 'oswald', size, 'Bold', 6, (40, 160, 255)), W / 2 + 14 * k, y, a * 0.7 * k, scale=sc, add=True)
    f = over(f, im, W / 2, y, a, blur=(1 - ease_out(lt / 0.2)) * 6, scale=sc, shadow=0.8)
    b = ease_out((lt - 0.25) / 0.4) * (1 - ss(t1 - 0.2, t1, t))
    w = int(300 * b)
    if w > 1:
        yy = int(y + size * 0.62)
        f[yy:yy + 6, W // 2 - w // 2:W // 2 + w // 2] = CRIMSON
    if sub:
        f = over(f, text_img(sub, 'inter', 34, 'SemiBold', 8, (200, 205, 210)), W / 2, y + size * 0.62 + 52, b, shadow=0.7)
    return f


LOOT = [(25.0, '+ КОНСЕРВА'), (25.6, '+ БИНТ'), (26.2, '+ МАГАЗИН 5.45'), (26.8, '+ ТЕПЛА КУРТКА')]


def overlays(f, t):
    # HOOK
    if t < 4.9:
        a = appear(t, 0.05, 0.25, 4.7, 0.25)
        k = math.exp(-max(0, t - 0.05) * 9)
        f = over(f, text_img('DAYZ.', 'oswald', 230, 'Bold', 10), 540 + 18 * k * math.sin(t * 90), 600, a, scale=1 + 0.3 * k, shadow=0.7)
        b = appear(t, 0.75, 0.3, 4.7, 0.25)
        kb = math.exp(-max(0, t - 0.75) * 10)
        if 0.75 <= t < 1.1:
            f = over(f, text_img('НОВИЙ ПОГЛЯД', 'oswald', 120, 'Bold', 6, (40, 160, 255)), 540 + 12 * kb, 790, b * 0.6 * kb, add=True)
        f = over(f, text_img('НОВИЙ ПОГЛЯД', 'oswald', 120, 'Bold', 6, CRIMSON_T), 540, 790, b, scale=1 + 0.25 * kb, shadow=0.7)
        c = appear(t, 1.4, 0.5, 4.7, 0.25)
        f = over(f, text_img('AZOVSTAL DAYZ  ·  VANILLA+', 'inter', 30, 'SemiBold', 8, (190, 196, 202)), 540, 905, c, shadow=0.6)
    # mock screens headings
    for n, a0, a1, h1 in (('intro', 4.75, 8.0, 'НАШЕ ІНТРО'), ('menu', 8.0, 11.0, 'ГОЛОВНЕ МЕНЮ')):
        if a0 <= t < a1:
            lt = t - a0
            a = ease_out(lt / 0.3)
            f = over(f, text_img('НОВИЙ ДИЗАЙН', 'inter', 30, 'SemiBold', 8, CRIMSON_T), 540, 300, a)
            f = over(f, text_img(h1, 'oswald', 96, 'Bold', 6), 540, 385 + 14 * (1 - a), a, blur=(1 - a) * 5)
            tag = text_img('КОНЦЕПТ  ·  У РОЗРОБЦІ', 'inter', 26, 'Medium', 5, (170, 176, 182))
            f = over(f, tag, 540, 1110, ease_out((lt - 0.3) / 0.4))
    cards = [('dev_ui', 11.0, 12.9, ['НАЛАШТУВАННЯ']), ('dev_build', 12.9, 14.4, ['БУДІВНИЦТВО']), ('dev_lock', 14.4, T_VANILLA, ['КОДОВИЙ ЗАМОК'])]
    for name, a0, a1, lines in cards:
        if a0 <= t < a1:
            lt = t - a0
            f = over(f, text_img('ВЛАСНІ МЕХАНІКИ', 'inter', 30, 'SemiBold', 8, CRIMSON_T), 540, 300, 1.0)
            for i, ln in enumerate(lines):
                a = appear(lt, 0.03 + i * 0.12, 0.3)
                f = over(f, text_img(ln, 'oswald', 96, 'Bold', 4), 540, 395 + i * 118 + 16 * (1 - a), a, blur=(1 - a) * 6)
            tag = text_img('КОНЦЕПТ  ·  У РОЗРОБЦІ', 'inter', 26, 'Medium', 5, (170, 176, 182))
            f = over(f, tag, 540, 478, appear(lt, 0.2, 0.3))
    f = big_title(f, t, T_VANILLA, T_NOTRADER, 'VANILLA+', 'БЕЗ ЗАЙВИХ МОДИФІКАЦІЙ')
    if T_NOTRADER <= t < T_PVP:
        f = big_title(f, t, T_NOTRADER, T_PVP, 'NO TRADER', 'БЕЗ ТРЕЙДЕРІВ', size=180)
    f = big_title(f, t, T_PVP, 24.1, 'PVP', 'КОЖНА ЗУСТРІЧ — РИЗИК', size=240, col=CRIMSON_T)
    if 24.1 <= t < T_FINAL:
        lt = t - 24.1
        a = appear(lt, 0.1, 0.4, T_FINAL - 24.1, 0.3)
        f = over(f, text_img('КЛАСИЧНЕ ВИЖИВАННЯ', 'oswald', 84, 'Bold', 6), 540, 330 + 12 * (1 - a), a, blur=(1 - a) * 5, shadow=0.8)
        f = over(f, text_img('ЗИМОВА ЧЕРНАРУСЬ', 'inter', 30, 'SemiBold', 10, CRIMSON_T), 540, 420, a, shadow=0.6)
        for k, (ta, s) in enumerate(LOOT):
            if ta <= t < ta + 2.2:
                b = ease_out((t - ta) / 0.25) * (1 - ss(ta + 1.9, ta + 2.2, t))
                im = text_img(s, 'inter', 34, 'SemiBold', 2, STEEL_T, pad=14)
                x = 60 + im.width / 2 - 40 * (1 - b)
                y = 560 + (k % 3) * 64
                ww, hh = im.width, 56
                xa, ya_ = int(x - ww / 2), int(y - hh / 2)
                f[ya_:ya_ + hh, xa:xa + ww] = f[ya_:ya_ + hh, xa:xa + ww] * (1 - 0.6 * b) + hexf('#0b0c0f') * 0.6 * b
                f[ya_:ya_ + hh, xa:xa + 4] = f[ya_:ya_ + hh, xa:xa + 4] * (1 - b) + CRIMSON * b
                f = over(f, im, x + 4, y, b)
    # FINAL
    if t >= T_IMPACT - 0.05:
        a = appear(t, T_IMPACT, 0.8)
        su = (t - 31.9) / 1.1 if 31.9 <= t <= 33.0 else None
        yy, xx = np.mgrid[0:H:4, 0:W:4]
        g = np.exp(-(((xx - 540) / 420.0) ** 2 + ((yy - 560) / 420.0) ** 2)).astype(np.float32)
        g = np.asarray(Image.fromarray(g, 'F').resize((W, H), Image.BILINEAR), np.float32)
        fl = 0.06 * a + 0.14 * math.exp(-max(0, t - T_IMPACT) * 3)
        f = f + g[..., None] * STEEL * fl
        f = over(f, logo_frame(400, su), 540, 540, a, blur=(1 - a) * 10, scale=1.0 + 0.04 * (1 - ease_out((t - T_IMPACT) / 4)))
        b = appear(t, 32.1, 0.5)
        f = over(f, text_img('НОВИЙ ВИГЛЯД.', 'oswald', 104, 'Bold', 6), 540, 830 + 14 * (1 - b), b, blur=(1 - b) * 6)
        c = appear(t, 33.8, 0.25)
        kc = math.exp(-max(0, t - 33.8) * 10)
        f = over(f, text_img('СПРАВЖНІЙ DAYZ', 'oswald', 104, 'Bold', 6, CRIMSON_T), 540, 960, c, scale=1 + 0.25 * kc)
        if t >= T_CTA:
            d = ease_out((t - T_CTA) / 0.35)
            bx0, bx1, by0, by1 = 90, 990, 1085, 1255
            f[by0:by1, bx0:bx1] = f[by0:by1, bx0:bx1] * (1 - 0.85 * d) + hexf('#0b0c0f') * 0.85 * d
            f[by0:by0 + 4, bx0:bx1] = f[by0:by0 + 4, bx0:bx1] * (1 - d) + CRIMSON * d
            f = over(f, text_img('А ТИ ЗА VANILLA+ ЧИ ЗА МОДИ?', 'oswald', 58, 'Bold', 3), 540, 1140 + 10 * (1 - d), d)
            blink = 0.65 + 0.35 * math.cos((t - T_CTA) * 6)
            f = over(f, text_img('ПИШИ В КОМЕНТАРЯХ  ↓', 'inter', 34, 'SemiBold', 6, CRIMSON_T), 540, 1212, d * blink)
    return f


def disclaimer(f, t):
    on = [n for n, a, b in SCHED if a <= t < b and n in GEN]
    if on and t > 0.6:
        a = 0.5 * min(ss(0.6, 1.2, t), 1.0)
        f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 200, a)
    return f


def punch(f, t):
    z, sh = 1.0, (0, 0)
    for th in HITS:
        if th <= t < th + 0.5:
            k = math.exp(-(t - th) * 9)
            z = max(z, 1 + 0.07 * k)
            r = np.random.default_rng(int(t * 1000))
            sh = (int(r.integers(-9, 10) * k), int(r.integers(-9, 10) * k))
    if z <= 1.002 and sh == (0, 0):
        return f
    im = Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8))
    cw, ch = W / z, H / z
    x0, y0 = (W - cw) / 2 + sh[0], (H - ch) / 2 + sh[1]
    im = im.resize((W, H), Image.BILINEAR, box=(x0, y0, x0 + cw, y0 + ch))
    return np.asarray(im, np.float32) / 255


VIG = None
GRAIN = None


def frame(i):
    global VIG, GRAIN
    if VIG is None:
        VIG = vignette(0.6)
        GRAIN = grain_bank()
    t = i / FPS
    cur = [s for s in SCHED if s[1] <= t < s[2]][0]
    name, a, b = cur
    fcur = render_scene(name, t, t - a)
    if name not in ('final', 'intro_mock', 'menu_mock') and not name.startswith('dev_'):
        fcur = grade(fcur, **GRADES.get(name, {}))
    idx = SCHED.index(cur)
    if idx > 0 and t < a + XF and name not in HARD:
        pn, pa, pb = SCHED[idx - 1]
        fprev = render_scene(pn, t, t - pa)
        if pn not in ('final', 'intro_mock', 'menu_mock') and not pn.startswith('dev_'):
            fprev = grade(fprev, **GRADES.get(pn, {}))
        k = ss(a, a + XF, t)
        fcur = fprev * (1 - k) + fcur * k
    f = fcur
    # white flash on hard hits
    for th in HITS:
        if th <= t < th + 0.12:
            f = f + (1 - (t - th) / 0.12) * 0.25
    f = f * VIG + GRAPHITE * (1 - VIG) * 0.6
    f = f + GRAIN[i % len(GRAIN)][..., None] * 0.018
    if t < 0.12:
        f = f * ss(0.0, 0.12, t)
    if T_FINAL - 0.25 <= t < T_FINAL:
        k = ss(T_FINAL - 0.25, T_FINAL, t)
        f = f * (1 - k) + GRAPHITE * k
    f = overlays(f, t)
    f = punch(f, t)
    f = hero(f, t, i)
    cap_y = 1180 if (t < T_FINAL - 0.1 or t >= T_CTA) else 1420
    if t < T_CTA:
        f = captions(f, t, cap_y)
    f = disclaimer(f, t)
    if t > DUR - 0.35:
        f = f * (1 - ss(DUR - 0.35, DUR, t)) + GRAPHITE * ss(DUR - 0.35, DUR, t)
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
