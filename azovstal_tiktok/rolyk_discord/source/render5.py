import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import *
from scenes import *
import render4 as R4
from render3 import text_img, over, logo_frame, appear, get, _C
from timeline5 import *

WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out5"
R4.CHUNKS = CHUNKS
R4.HOT = HOT

SCHED = [('comments', 0.0, T_TOMORROW), ('tomorrow', T_TOMORROW, T_DISCORD), ('discord', T_DISCORD, T_WINTER),
         ('winter', T_WINTER, T_LOGO), ('final', T_LOGO, DUR + 0.1)]
HITS = [T_TOMORROW, T_DISCORD, T_WINTER, T_LOGO]
GEN = {'comments', 'winter'}


def rrect(d, box, r, fill, outline=None, width=1):
    d.rounded_rectangle(box, r, fill=fill, outline=outline, width=width)


# ------------------------------------------------------------------ comments (real ones from the screenshots)
COMMENTS = [  # (appear t, name, text, avatar, cx, cy)
    (0.35, 'SaLDiK', ['діскорд вже є в вас?', 'хочу зайти'], 'S', 470, 400),
    (1.15, 'Андрей', ['дай дис канала'], 'А', 600, 640),
    (2.85, 'AZOVSTAL DAYZ · Автор', ['Скоро з’явиться вже'], 'logo', 560, 850),
]
_CB = {}


def comment_card(k):
    if k not in _CB:
        _, name, lines, av, _, _ = COMMENTS[k]
        fn = font('inter', 26, 'Medium'); ft = font('inter', 36, 'SemiBold')
        tw = max([text_width(name, fn)] + [text_width(l, ft) for l in lines])
        w = int(tw + 170); h = 70 + 48 * len(lines) + 40
        im = Image.new('RGBA', (w + 40, h + 40), (0, 0, 0, 0))
        sh = Image.new('L', im.size, 0)
        ImageDraw.Draw(sh).rounded_rectangle([20, 26, w + 20, h + 26], 28, fill=150)
        sh = sh.filter(ImageFilter.GaussianBlur(12))
        im.putalpha(sh)
        im = Image.composite(Image.new('RGBA', im.size, (0, 0, 0, 150)), Image.new('RGBA', im.size, (0, 0, 0, 0)), sh)
        d = ImageDraw.Draw(im)
        rrect(d, [20, 20, w + 20, h + 20], 28, (246, 246, 247, 255))
        # avatar
        if av == 'logo':
            d.ellipse([44, 44, 116, 116], fill=(16, 17, 20, 255))
            lg = logo_frame(46)
            im.alpha_composite(lg, (80 - lg.width // 2, 80 - lg.height // 2))
        else:
            d.ellipse([44, 44, 116, 116], fill=(190, 194, 200, 255))
            fa = font('inter', 34, 'Bold')
            d.text((80, 80), av, font=fa, fill=(255, 255, 255, 255), anchor='mm')
        d.text((138, 46), name, font=fn, fill=(130, 133, 140, 255))
        for i, l in enumerate(lines):
            d.text((138, 82 + i * 48), l, font=ft, fill=(22, 23, 26, 255))
        fr = font('inter', 22, 'Medium')
        d.text((138, 82 + len(lines) * 48 + 8), 'Відповісти', font=fr, fill=(150, 153, 160, 255))
        # heart
        hx, hy = w - 20, 70
        d.text((hx, hy), '♡', font=font('inter', 34, 'Regular'), fill=(150, 153, 160, 255), anchor='mm')
        _CB[k] = im
    return _CB[k]


def comments_overlay(f, t):
    for k, (ta, *_r, cx, cy) in enumerate(COMMENTS):
        if t < ta or t > T_TOMORROW + 0.05:
            continue
        lt = t - ta
        p = min(1.0, lt / 0.3)
        s = 1 + 0.12 * math.sin(p * math.pi) * (1 - p) * 3 if p < 1 else 1.0
        s = 0.6 + 0.4 * ease_out(p) + 0.06 * math.sin(min(1, lt / 0.35) * math.pi)
        a = ease_out(lt / 0.15)
        out = ss(T_TOMORROW - 0.3, T_TOMORROW, t)
        fy = cy - 8 * math.sin(t * 1.6 + k) - 900 * out ** 2 * (1 if k % 2 else 1)
        f = over(f, comment_card(k), cx + (k - 1) * 200 * out, fy, a * (1 - out * 0.5), scale=s)
    return f


# ------------------------------------------------------------------ "ВЖЕ ЗАВТРА"
def tomorrow_bg(t, lt):
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    pul = 1 + 0.15 * math.sin(lt * 4)
    g = np.exp(-(((xx - 540) / 520.0) ** 2 + ((yy - 680) / 600.0) ** 2)) * pul
    ring_r = 120 + 1400 * ease_out(lt / 1.2)
    rr = np.sqrt((xx - 540) ** 2 + (yy - 680) ** 2)
    ring = np.exp(-((rr - ring_r) / 30) ** 2) * (1 - ss(0.0, 1.2, lt))
    g = np.asarray(Image.fromarray(g.astype(np.float32), 'F').resize((W, H), Image.BILINEAR), np.float32)
    ring = np.asarray(Image.fromarray(ring.astype(np.float32), 'F').resize((W, H), Image.BILINEAR), np.float32)
    f = np.broadcast_to(GRAPHITE, (H, W, 3)).copy()
    f = f + g[..., None] * CRIMSON * 0.22 + ring[..., None] * CRIMSON * 0.6
    if 'tsnow' not in _C:
        _C['tsnow'] = Snow(260, 17, size=(0.8, 2.2), speed=(40, 90), wind=-20)
    f = add_snow(f, _C['tsnow'], None, t, 1.0, 0.4)
    return f


def tomorrow_overlay(f, t):
    if not (T_TOMORROW <= t < T_DISCORD):
        return f
    lt = t - T_TOMORROW
    out = 1 - ss(T_DISCORD - 0.2, T_DISCORD, t)
    a = ease_out(lt / 0.15) * out
    k = math.exp(-lt * 9)
    f = over(f, text_img('ВЖЕ', 'oswald', 210, 'Bold', 10), 540 + 16 * k * math.sin(lt * 80), 520, a, scale=1 + 0.4 * k, shadow=0.7)
    b = ease_out((lt - 0.4) / 0.15) * out
    kb = math.exp(-max(0, lt - 0.4) * 9)
    if lt > 0.4:
        f = over(f, text_img('ЗАВТРА', 'oswald', 250, 'Bold', 8, (255, 60, 80)), 540 - 14 * kb, 740, b * 0.6 * kb, scale=1 + 0.35 * kb, add=True)
        f = over(f, text_img('ЗАВТРА', 'oswald', 250, 'Bold', 8, CRIMSON_T), 540, 740, b, scale=1 + 0.35 * kb, shadow=0.7)
    c = ease_out((lt - 1.1) / 0.4) * out
    f = over(f, text_img('ВІДКРИВАЄМО DISCORD', 'inter', 44, 'Bold', 8), 540, 900, c, shadow=0.6)
    w = int(360 * c)
    if w > 1:
        f[950:955, 540 - w // 2:540 + w // 2] = CRIMSON
    f = over(f, text_img('СПІЛЬНОТА AZOVSTAL DAYZ', 'inter', 30, 'Medium', 8, (180, 186, 192)), 540, 1000, ease_out((lt - 1.5) / 0.4) * out)
    return f


# ------------------------------------------------------------------ chat-app mock (concept)
PX, PY, PW, PH = 50, 250, 980, 830
CHANS = [('ІНФОРМАЦІЯ', None), ('новини', 0), ('правила', 1), ('розробка', 2), ('СПІЛЬНОТА', None), ('загальний', 3),
         ('пошук-тіммейтів', 4), ('скріншоти', 5), ('ГОЛОСОВІ', None), ('Загальний', 'v'), ('Пати', 'v')]
MSGS = {
    3: [('Виживальник_1', 'Всім привіт! Нарешті є діскорд', (120, 170, 255)), ('Виживальник_2', 'Хто вже чекає відкриття сервера?', (110, 210, 150)),
        ('Виживальник_3', 'Я! Готую спорядження', (230, 180, 90))],
    4: [('Виживальник_2', 'Шукаю пати на північ, нас двоє', (110, 210, 150)), ('Виживальник_4', '+ я, мікрофон є', (200, 130, 230))],
    2: [('AZOVSTAL DAYZ', 'Тут ділимося прогресом розробки', CRIMSON_T)],
    0: [('AZOVSTAL DAYZ', 'Головні новини проєкту — першими тут', CRIMSON_T)],
}


def chat_img(t):
    lt = t - T_DISCORD
    im = Image.new('RGB', (PW, PH), (23, 24, 28))
    d = ImageDraw.Draw(im)
    # server rail
    d.rectangle([0, 0, 88, PH], fill=(11, 12, 15))
    d.rounded_rectangle([14, 18, 74, 78], 18, fill=(16, 17, 20))
    lg = logo_frame(44)
    im.paste(lg, (44 - lg.width // 2, 48 - lg.height // 2), lg)
    d.rounded_rectangle([0, 30, 5, 66], 3, fill=STEEL_T)
    for k in range(3):
        d.ellipse([22, 100 + k * 70, 66, 144 + k * 70], fill=(30, 32, 37))
    # channel list
    d.rectangle([88, 0, 360, PH], fill=(17, 18, 22))
    d.rectangle([88, 0, 360, 64], fill=(15, 16, 19))
    d.text((106, 32), 'AZOVSTAL DAYZ', font=font('inter', 24, 'Bold'), fill=STEEL_T, anchor='lm')
    d.line([88, 64, 360, 64], fill=(8, 8, 10), width=2)
    cur = None
    for ts, ci in CH_SW:
        if t >= ts:
            cur = ci; cur_t = ts
    y = 90
    fc = font('inter', 23, 'Medium'); fcat = font('inter', 17, 'Bold')
    for name, idx in CHANS:
        if idx is None:
            y += 10
            d.text((104, y), name, font=fcat, fill=(120, 125, 132))
            y += 34
            continue
        act = idx == cur
        if act:
            d.rounded_rectangle([98, y - 6, 350, y + 34], 6, fill=(40, 42, 48))
        col = STEEL_T if act else (140, 145, 152)
        pre = '🔊' if idx == 'v' else '#'
        if idx == 'v':
            d.polygon([(112, y + 10), (118, y + 10), (126, y + 3), (126, y + 27), (118, y + 20), (112, y + 20)], fill=col)
        else:
            d.text((110, y + 14), '#', font=font('inter', 26, 'Medium'), fill=(110, 115, 122), anchor='lm')
        d.text((138, y + 14), name, font=fc, fill=col, anchor='lm')
        if idx in (0, 2) and cur != idx:
            d.ellipse([338, y + 9, 348, y + 19], fill=CRIMSON_T)
        y += 44
    # user bar
    d.rectangle([88, PH - 70, 360, PH], fill=(13, 14, 17))
    d.ellipse([102, PH - 56, 144, PH - 14], fill=(60, 64, 72))
    d.text((156, PH - 35), 'ти', font=font('inter', 22, 'SemiBold'), fill=STEEL_T, anchor='lm')
    # chat
    cx0 = 360
    d.rectangle([cx0, 0, PW, 64], fill=(23, 24, 28))
    d.line([cx0, 64, PW, 64], fill=(10, 10, 12), width=2)
    chn = [n for n, i in CHANS if i == cur][0] if cur is not None else 'загальний'
    d.text((cx0 + 22, 32), '#  ' + chn, font=font('inter', 25, 'Bold'), fill=STEEL_T, anchor='lm')
    if cur is not None:
        msgs = MSGS[cur]
        n = len(msgs)
        y0 = PH - 120 - 104 * n
        for k, (u, txt, col) in enumerate(msgs):
            ta = cur_t + 0.15 + k * 0.45
            p = ease_out((t - ta) / 0.25)
            if p <= 0:
                continue
            yy = int(y0 + k * 104 + 30 * (1 - p))
            ov = Image.new('RGBA', (PW - cx0, 104), (0, 0, 0, 0))
            od = ImageDraw.Draw(ov)
            if u == 'AZOVSTAL DAYZ':
                od.ellipse([20, 14, 72, 66], fill=(16, 17, 20, 255))
                lg2 = logo_frame(36); ov.alpha_composite(lg2, (46 - lg2.width // 2, 40 - lg2.height // 2))
            else:
                od.ellipse([20, 14, 72, 66], fill=tuple(int(c * 0.55) for c in col) + (255,))
                od.text((46, 40), u[-1], font=font('inter', 24, 'Bold'), fill=(255, 255, 255, 255), anchor='mm')
            od.text((88, 14), u, font=font('inter', 23, 'Bold'), fill=col + (255,))
            uw = text_width(u, font('inter', 23, 'Bold'))
            od.text((88 + uw + 14, 18), 'сьогодні', font=font('inter', 17, 'Medium'), fill=(110, 115, 122, 255))
            od.text((88, 50), txt, font=font('inter', 25, 'Regular'), fill=(220, 222, 226, 255))
            al = ov.split()[3].point(lambda v: int(v * p))
            ov.putalpha(al)
            im.paste(ov, (cx0, yy), ov)
        # typing
        if t > cur_t + 0.15 + n * 0.45:
            dots = '•' * (1 + int((t * 3) % 3))
            d.text((cx0 + 24, PH - 96), f'Виживальник_5 друкує {dots}', font=font('inter', 19, 'Medium'), fill=(120, 125, 132))
    # input
    d.rounded_rectangle([cx0 + 20, PH - 66, PW - 20, PH - 16], 10, fill=(34, 36, 41))
    d.text((cx0 + 40, PH - 41), f'Написати в #{chn}', font=font('inter', 21, 'Regular'), fill=(110, 115, 122), anchor='lm')
    return im


def discord_scene(t, lt):
    f = get('dev').render(t, 'ui', -10) * 0.8
    p = ease_out(lt / 0.35)
    sc = (0.92 + 0.08 * p) * (1 + 0.02 * lt / 8)
    im = chat_img(t)
    w, h = int(PW * sc), int(PH * sc)
    a = np.asarray(im.resize((w, h), Image.BILINEAR), np.float32) / 255
    x0, y0 = W // 2 - w // 2, PY + PH // 2 - h // 2
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    gl = np.exp(-(((xx - 540) / 620) ** 2 + ((yy - (PY + PH / 2)) / 560) ** 2)) * 0.12
    gl = np.asarray(Image.fromarray(gl, 'F').resize((W, H), Image.BILINEAR), np.float32)
    f = f + gl[..., None] * (STEEL * 0.4 + CRIMSON * 0.6)
    f[y0 - 3:y0 + h + 3, x0 - 3:x0 + w + 3] = STEEL * 0.18
    f[y0:y0 + h, x0:x0 + w] = a * p + f[y0:y0 + h, x0:x0 + w] * (1 - p)
    return f


# ------------------------------------------------------------------ winter + other survivors
SURV = [(17.3, 250, 300, 0.9), (17.9, 860, 260, -1), (18.5, 420, 210, 1), (19.1, 700, 230, -1), (19.7, 120, 190, 1), (20.3, 980, 200, -1)]


def winter_scene(t, lt):
    sc = get('field')
    f = compose(sc.layers, 1.05, -26 * lt, 0)
    f = apply_fog(f, sc.fog, lt, 40, vprofile(1230, 240, 0.5, 0.04))
    for ta, x, hh, facing in SURV:
        if t < ta:
            continue
        a = ease_out((t - ta) / 0.7)
        key = ('surv', hh, facing)
        if key not in _C:
            m, foot = figure_mask(hh, 'stand', helmet=True, facing=1 if facing > 0 else -1)
            _C[key] = (m, foot)
        m, foot = _C[key]
        gy = 1330 + 0.55 * hh
        M = paste_mask((H, W), m, int(x - 26 * lt * 0.6 - foot[0]), int(gy - foot[1]))
        haze = 0.35 * (1 - (hh - 180) / 160)
        col = hexf('#0c0d10') * (1 - haze) + FOG_COL * haze
        f = f * (1 - M[..., None] * a) + col * M[..., None] * a
        f = f + rim_light(M, STEEL, 0.25 * a, dy=4)
    f = add_snow(f, sc.snow_f, sc.snow_n, lt, 1.2, 0.8, 0.55)
    return f


def render_scene(name, t, lt):
    if name == 'comments':
        f = grade(get('A').render(lt + 0.4), sat=0.6, contrast=0.22, exposure=0.85)
        return f * 0.7
    if name == 'tomorrow':
        return tomorrow_bg(t, lt)
    if name == 'discord':
        return discord_scene(t, lt)
    if name == 'winter':
        return grade(winter_scene(t, lt), sat=0.55, contrast=0.2, exposure=1.0)
    if name == 'final':
        return tomorrow_bg(t, 5 + lt) * 0.85 + GRAPHITE * 0.15


# ------------------------------------------------------------------ hero (approaches camera at the start)
def hero5(f, t, i):
    pose = [p for ts, p in POSES if t >= ts][-1]
    t0 = [ts for ts, p in POSES if t >= ts][-1]
    a, headx, sm = R4.hero_img(pose)
    ve = R4.voice_env()[min(i, len(R4.voice_env()) - 1)]
    app = ease_out(t / 3.0) if t < 3.0 else 1.0
    zs = 0.55 + 0.45 * app
    hx_target = 540 + 200 * app
    pop = math.exp(-(t - t0) * 11) * 0.055 if t0 > 0 else 0.0
    breath = 5 * math.sin(2 * math.pi * 0.28 * t)
    walk_bob = (1 - app) * 14 * abs(math.sin(t * 5.2))
    scale = zs * (1 + pop + 0.012 * ve)
    h, w = a.shape[:2]
    im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA')
    if abs(scale - 1) > 0.002:
        im = im.resize((int(w * scale), int(h * scale)), Image.BILINEAR)
        sm2 = np.asarray(Image.fromarray(sm.astype(np.float32), 'F').resize((im.width, im.height), Image.BILINEAR), np.float32)
    else:
        sm2 = sm
    a2 = np.asarray(im, np.float32) / 255
    if t < 3.0:  # far away: hazier
        hz = (1 - app) * 0.45
        a2[..., :3] = a2[..., :3] * (1 - hz) + FOG_COL * hz * 0.7
    h2, w2 = a2.shape[:2]
    x0 = int(hx_target - headx * scale)
    bottom = H + 30 - (1 - app) * 330
    y0 = int(bottom - h2 + breath - 10 * ve - walk_bob)
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(W, x0 + w2), min(H, y0 + h2)
    if xb <= xa or yb <= ya:
        return f
    sub = a2[ya - y0:yb - y0, xa - x0:xb - x0]
    shd = sm2[ya - y0:yb - y0, xa - x0:xb - x0, None]
    f[ya:yb, xa:xb] *= 1 - 0.55 * np.clip(shd * 1.4, 0, 1)
    al = sub[..., 3:4]
    f[ya:yb, xa:xb] = f[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
    return f


def voice_env5():
    from scipy.io import wavfile
    n = int(DUR * FPS) + 2
    e = np.zeros(n)
    for c, at in VOICE:
        sr, x = wavfile.read(f"{WD}/tts5/{c}.wav")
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


R4.VENV = voice_env5()


# ------------------------------------------------------------------ overlays
def overlays(f, t):
    f = comments_overlay(f, t)
    f = tomorrow_overlay(f, t)
    if T_DISCORD <= t < T_WINTER:
        lt = t - T_DISCORD
        a = ease_out(lt / 0.3) * (1 - ss(T_WINTER - 0.2, T_WINTER, t))
        f = over(f, text_img('НАШ DISCORD', 'oswald', 84, 'Bold', 6), 540, 150, a)
        f = over(f, text_img('ЕСКІЗ  ·  ФІНАЛЬНИЙ ВИГЛЯД МОЖЕ ВІДРІЗНЯТИСЯ', 'inter', 22, 'Medium', 4, (160, 166, 172)), 540, 218, a)
    if T_WINTER <= t < T_LOGO:
        lt = t - T_WINTER
        a = appear(lt, 0.15, 0.4, T_LOGO - T_WINTER, 0.3)
        f = over(f, text_img('СПІЛЬНОТА', 'oswald', 110, 'Bold', 8), 540, 330 + 12 * (1 - a), a, blur=(1 - a) * 5, shadow=0.8)
        f = over(f, text_img('ВИЖИВАЛЬНИКІВ', 'oswald', 110, 'Bold', 8, CRIMSON_T), 540, 450 + 12 * (1 - a), appear(lt, 0.35, 0.4, T_LOGO - T_WINTER, 0.3), shadow=0.8)
    if t >= T_LOGO:
        lt = t - T_LOGO
        a = appear(lt, 0.1, 0.7)
        su = (lt - 0.7) / 1.0 if 0.7 <= lt <= 1.7 else None
        f = over(f, logo_frame(300, su), 540, 360, a, blur=(1 - a) * 8, scale=1 + 0.04 * (1 - ease_out(lt / 4)))
        b = appear(lt, 0.6, 0.5)
        f = over(f, text_img('ТВОЯ ІСТОРІЯ', 'oswald', 110, 'Bold', 6), 540, 610 + 14 * (1 - b), b, blur=(1 - b) * 6)
        c = appear(lt, 1.0, 0.5)
        f = over(f, text_img('ПОЧИНАЄТЬСЯ ТУТ', 'oswald', 110, 'Bold', 6, CRIMSON_T), 540, 735 + 14 * (1 - c), c, blur=(1 - c) * 6)
        dd = appear(lt, 1.5, 0.5)
        f = over(f, text_img('DISCORD AZOVSTAL DAYZ  ·  ВЖЕ ЗАВТРА', 'inter', 32, 'SemiBold', 5, (200, 205, 210)), 540, 840, dd)
        # subscribe button with a tap
        e = appear(lt, 0.4, 0.35)
        if e > 0:
            tap = 23.75
            done = t >= tap + 0.12
            press = 1 - 0.08 * math.exp(-((t - tap) / 0.08) ** 2)
            bw, bh = 470, 96
            im = Image.new('RGBA', (bw + 20, bh + 20), (0, 0, 0, 0))
            dr = ImageDraw.Draw(im)
            dr.rounded_rectangle([10, 10, bw + 10, bh + 10], 48, fill=(CRIMSON_T if not done else (44, 46, 52)) + (255,))
            lbl = 'ПІДПИСАТИСЯ' if not done else 'ТИ ПІДПИСАНИЙ'
            cxl = (bw + 20) / 2 + (0 if not done else 24)
            dr.text((cxl, (bh + 20) / 2), lbl, font=font('oswald', 44, 'SemiBold'), fill=(245, 246, 247, 255), anchor='mm')
            if done:
                lw = text_width(lbl, font('oswald', 44, 'SemiBold'))
                x1 = cxl - lw / 2 - 52; y1 = (bh + 20) / 2
                dr.line([(x1, y1), (x1 + 12, y1 + 12), (x1 + 34, y1 - 14)], fill=CRIMSON_T + (255,), width=7)
            f = over(f, im, 540, 980, e, scale=press * (0.9 + 0.1 * e), shadow=0.6)
            if tap <= t < tap + 0.5:
                r = (t - tap) * 500
                yy, xx = np.mgrid[900:1060, 260:820].astype(np.float32)
                ring = np.exp(-((np.sqrt((xx - 600) ** 2 + (yy - 1000) ** 2) - r) / 8) ** 2) * (1 - (t - tap) / 0.5)
                f[900:1060, 260:820] += ring[..., None] * 0.5
            if tap - 0.6 <= t < tap + 0.5:  # finger cursor
                k = ease_out((t - tap + 0.6) / 0.5)
                fx, fy = 600 + 120 * (1 - k), 1000 + 160 * (1 - k)
                ci = Image.new('RGBA', (60, 60), (0, 0, 0, 0))
                ImageDraw.Draw(ci).ellipse([6, 6, 54, 54], fill=(245, 246, 247, 200), outline=(16, 17, 20, 255), width=3)
                f = over(f, ci, fx, fy, 1 - ss(tap + 0.3, tap + 0.5, t))
    return f


def disclaimer(f, t):
    on = [n for n, a, b in SCHED if a <= t < b and n in GEN]
    if on and t > 0.5:
        f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 150 if t < T_TOMORROW else 200, 0.45 * ss(0.5, 1.0, t))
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
        if th <= t < th + 0.12:
            f = f + (1 - (t - th) / 0.12) * 0.25
    f = f * VIG + GRAPHITE * (1 - VIG) * 0.6
    f = f + GRAIN[i % len(GRAIN)][..., None] * 0.018
    if t < 0.1:
        f = f * ss(0.0, 0.1, t)
    f = overlays(f, t)
    R4.HITS = HITS
    f = R4.punch(f, t)
    f = hero5(f, t, i)
    f = R4.captions(f, t, 1180)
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
