import numpy as np, math, sys, os, subprocess, time
from PIL import Image, ImageDraw, ImageFilter, ImageFont
sys.path.insert(0, os.path.dirname(__file__))
from gfx import *
from scenes import *
import render4 as R4
import render5 as R5
import render6 as R6
from render3 import text_img, over, logo_frame, appear, get, _C
from timeline7 import *

WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out7"
R4.CHUNKS = CHUNKS
R4.HOT = HOT
glitch_title, chip, strike = R6.glitch_title, R6.chip, R6.strike

SCHED = [('split', 0.0, T_READ), ('vs', T_READ, T_NORMAL), ('normal', T_NORMAL, T_TAKE), ('take', T_TAKE, T_ATMO),
         ('atmo', T_ATMO, T_FORUM), ('forum', T_FORUM, T_FINAL), ('final', T_FINAL, DUR + 0.1)]
HITS = [T_READ, T_NORMAL, T_TAKE, T_NOTALL, T_ATMO, T_FORUM, T_FINAL]
GEN = {'atmo'}
CJK = "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"

# ------------------------------------------------------------------ real comments (verbatim from the screenshots; emoji dropped)
LEFT = [('My Top Gameplay', '1pp чиста vanilla. 0 модів'), ('radik', 'Зробіть 1pp без патімоду і карти'), ('xoxma', 'ванила 1pp'),
        ('SaLDiK', 'я за ванілу'), ('Сергей', 'Максимум 3 гравця пліз ваніла +'), ('Obito Akatske', 'без карти і паті моду'),
        ('L1NkeD', 'прохання зробити fpp , без карти і паті моду, ваніла+'), ('Александр Гурченко', '1pp?')]
RIGHT = [('Bogdan Rud\'', 'я особисто за моди, але нормальні, такі як новий атмосферний одяг, патімод, паті макс 3/4 людини'),
         ('Iliya_yushchyk', 'ваніла плюс але 3pp'), ('ikikiki', 'Пве надеюсь с модами'), ('Obito Akatske', '+5гравців зразу'),
         ('东京复仇者', 'Робіть три різні сервери з своїми приколами і нюансами щоб кожному вгодити'),
         ('Red', 'тільки пвп?)'), ('morok', 'буде карта лівонія, та чи буде "топ отпімізация для пекарень"?'),
         ('东京复仇者', 'додайте хорошу стройку продуману і також броню на авто')]
PAIRS = [(LEFT[0], RIGHT[0]), (LEFT[2], RIGHT[1]), (LEFT[4], RIGHT[3]), (LEFT[5], RIGHT[2]), (LEFT[3], RIGHT[4])]
_CARD = {}


def name_font(name, size):
    if any(ord(c) > 0x2E80 for c in name):
        return ImageFont.truetype(CJK, size)
    return font('inter', size, 'Medium')


def wrap(txt, fnt, maxw):
    words, lines, cur = txt.split(), [], ''
    for w in words:
        t = (cur + ' ' + w).strip()
        if text_width(t, fnt) <= maxw:
            cur = t
        else:
            lines.append(cur); cur = w
    lines.append(cur)
    return lines


def card(name, txt, maxw=440, size=30, tint=None):
    key = (name, txt, maxw, size, tint)
    if key not in _CARD:
        fn = name_font(name, int(size * 0.75)); ft = font('inter', size, 'SemiBold')
        lines = wrap(txt, ft, maxw)
        if len(lines) > 3:
            lines = lines[:3]; lines[-1] = lines[-1].rstrip(',.') + '…'
        tw = max([text_width(name, fn)] + [text_width(l, ft) for l in lines])
        av = int(size * 1.7)
        w = int(tw + av + 70); lh = int(size * 1.32)
        h = int(size * 1.4 + lh * len(lines) + 30)
        im = Image.new('RGBA', (w + 40, h + 40), (0, 0, 0, 0))
        sh = Image.new('L', im.size, 0)
        ImageDraw.Draw(sh).rounded_rectangle([20, 26, w + 20, h + 26], 24, fill=150)
        sh = sh.filter(ImageFilter.GaussianBlur(12))
        im = Image.composite(Image.new('RGBA', im.size, (0, 0, 0, 150)), Image.new('RGBA', im.size, (0, 0, 0, 0)), sh)
        d = ImageDraw.Draw(im)
        d.rounded_rectangle([20, 20, w + 20, h + 20], 24, fill=(246, 246, 247, 255))
        if tint:
            d.rounded_rectangle([20, 20, 28, h + 20], 4, fill=tint + (255,))
        d.ellipse([40, 38, 40 + av, 38 + av], fill=(190, 194, 200, 255))
        d.text((40 + av / 2, 38 + av / 2), name[0].upper(), font=name_font(name[0], int(size * 0.85)) if ord(name[0]) > 0x2E80 else font('inter', int(size * 0.85), 'Bold'),
               fill=(255, 255, 255, 255), anchor='mm')
        x0 = 40 + av + 18
        d.text((x0, 34), name, font=fn, fill=(130, 133, 140, 255))
        for i, l in enumerate(lines):
            d.text((x0, 34 + size * 1.05 + i * lh), l, font=ft, fill=(22, 23, 26, 255))
        _CARD[key] = im
    return _CARD[key]


# ------------------------------------------------------------------ backgrounds
def split_bg(t, k=1.0):
    if 'splitbg' not in _C:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        f = np.broadcast_to(GRAPHITE, (H, W, 3)).copy()
        gl = np.exp(-(((xx - 150) / 520) ** 2 + ((yy - 700) / 800) ** 2))[..., None] * hexf('#4a5f7a') * 0.35
        gr = np.exp(-(((xx - 930) / 520) ** 2 + ((yy - 700) / 800) ** 2))[..., None] * CRIMSON * 0.30
        f = f + gl + gr
        f *= (0.92 + 0.16 * vnoise(W, H, 260, 3, 8))[..., None]
        _C['splitbg'] = f.astype(np.float32)
    f = _C['splitbg'].copy()
    if 'snow7' not in _C:
        _C['snow7'] = Snow(220, 71, size=(0.8, 2.0), speed=(30, 70), wind=-15)
    return add_snow(f, _C['snow7'], None, t, 1.0, 0.3)


def streams(f, t, op=1.0, x_l=275, x_r=805, speed=70):
    for side, lst, x, dirn in ((0, LEFT, x_l, -1), (1, RIGHT, x_r, 1)):
        hs = [card(n, c, 400, 27, (120, 150, 190) if side == 0 else CRIMSON_T).height - 18 for n, c in lst]
        tot = sum(hs)
        off = (t * speed * dirn) % tot
        y = 400 - off
        for rep in range(3):
            for (n, c), h in zip(lst, hs):
                cy = y + h / 2
                if 340 < cy < 1130:
                    fade = min(1, (cy - 340) / 90, (1130 - cy) / 90)
                    f = over(f, card(n, c, 400, 27, (120, 150, 190) if side == 0 else CRIMSON_T), x, cy, op * fade)
                y += h
    return f


def vs_scene(f, t):
    lt = t - T_READ
    dur = (T_NORMAL - T_READ) / len(PAIRS)
    k = min(len(PAIRS) - 1, int(lt / dur))
    pl = lt - k * dur
    (n1, c1), (n2, c2) = PAIRS[k]
    a = ease_out(pl / 0.18)
    out = ss(dur - 0.12, dur, pl) if k < len(PAIRS) - 1 else 0
    f = over(f, card(n1, c1, 620, 36, (120, 150, 190)), 540 - 500 * (1 - a) - 600 * out, 470, 1.0, scale=1 + 0.04 * math.exp(-pl * 8))
    f = over(f, card(n2, c2, 620, 36, CRIMSON_T), 540 + 500 * (1 - a) + 600 * out, 870, 1.0, scale=1 + 0.04 * math.exp(-pl * 8))
    kk = math.exp(-pl * 7)
    f = over(f, text_img('VS', 'oswald', 120, 'Bold', 6, CRIMSON_T), 540, 670, a, scale=1 + 0.4 * kk, shadow=0.8)
    return f


def forum_img(t):
    lt = t - T_FORUM
    PW, PH = 960, 840
    im = Image.new('RGB', (PW, PH), (23, 24, 28))
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, PW, 76], fill=(17, 18, 22))
    d.text((28, 38), '#', font=font('inter', 34, 'Medium'), fill=(110, 115, 122), anchor='lm')
    d.text((62, 38), 'пропозиції', font=font('inter', 30, 'Bold'), fill=STEEL_T, anchor='lm')
    lg = logo_frame(40); im.paste(lg, (PW - 70, 18), lg)
    # tags row
    x = 28
    for tg in ['Усі', 'На розгляді', 'У роботі', 'Реалізовано', 'Не плануємо']:
        fw = text_width(tg, font('inter', 20, 'SemiBold')) + 32
        d.rounded_rectangle([x, 92, x + fw, 128], 18, fill=(36, 38, 44))
        d.text((x + fw / 2, 110), tg, font=font('inter', 20, 'SemiBold'), fill=(180, 184, 190), anchor='mm')
        x += fw + 10
    # posts
    cols = {'НА РОЗГЛЯДІ': (220, 170, 60), 'У РОБОТІ': (90, 150, 230), 'РЕАЛІЗОВАНО': (80, 190, 120), 'НЕ ПЛАНУЄМО': (130, 134, 140)}
    new_t = wt('залишати')
    posts = 4 + (1 if t >= new_t else 0)
    y = 148
    for i in range(posts):
        isnew = (t >= new_t and i == 0)
        idx = i if not (t >= new_t) else i - 1
        p = ease_out((t - new_t) / 0.35) if isnew else ease_out((lt - 0.15 - i * 0.12) / 0.3)
        if p <= 0:
            y += 136
            continue
        hcard = 124
        ov = Image.new('RGBA', (PW - 40, hcard), (0, 0, 0, 0))
        od = ImageDraw.Draw(ov)
        od.rounded_rectangle([0, 0, PW - 41, hcard - 1], 12, fill=(32, 34, 40, 255) if not isnew else (44, 30, 34, 255),
                             outline=(60, 63, 70, 255) if not isnew else CRIMSON_T + (255,), width=2)
        od.ellipse([20, 20, 70, 70], fill=(70, 74, 82, 255))
        title = 'ТВОЯ ІДЕЯ' if isnew else f'Ідея гравця #{idx + 1}'
        od.text((88, 22), title, font=font('inter', 26, 'Bold'), fill=STEEL_T + (255,))
        for k, wl in enumerate([0.62, 0.45]):
            od.rounded_rectangle([88, 62 + k * 24, 88 + int((PW - 400) * wl), 74 + k * 24], 6, fill=(62, 65, 72, 255))
        # votes / comments
        votes = 3 + idx * 2 if not isnew else int(1 + max(0, t - new_t) * 2.5)
        comm = (2 + idx) + (int(max(0, t - wt('обговорювати')) * 1.2) if (isnew or idx == 0) and t >= wt('обговорювати') else 0)
        od.text((PW - 250, 100), f'▲ {votes}', font=font('inter', 20, 'SemiBold'), fill=(160, 166, 172, 255), anchor='lm')
        od.rounded_rectangle([PW - 165, 90, PW - 145, 106], 4, outline=(160, 166, 172, 255), width=2)
        od.text((PW - 138, 100), f'{comm}', font=font('inter', 20, 'SemiBold'), fill=(160, 166, 172, 255), anchor='lm')
        # status
        st_i = idx if not isnew else 0
        if not isnew and st_i < len(STATUSES) and t >= STATUSES[st_i][0]:
            ts, lab = STATUSES[st_i]
            q = ease_out((t - ts) / 0.2)
            c = cols[lab]
            fw = text_width(lab, font('inter', 20, 'Bold')) + 34
            sx = PW - 60 - fw
            od.rounded_rectangle([sx, 18, sx + fw, 54], 18, fill=c + (int(255 * q),))
            od.text((sx + fw / 2, 36), lab, font=font('inter', 20, 'Bold'), fill=(16, 17, 20, int(255 * q)), anchor='mm')
        al = ov.split()[3].point(lambda v: int(v * p))
        ov.putalpha(al)
        im.paste(ov, (20 + int(40 * (1 - p)), y), ov)
        y += 136
    return im


def forum_scene(t, lt):
    f = get('dev').render(t, 'ui', -10) * 0.8
    p = ease_out(lt / 0.35)
    im = forum_img(t)
    sc = (0.93 + 0.07 * p)
    w, h = int(im.width * sc), int(im.height * sc)
    a = np.asarray(im.resize((w, h), Image.BILINEAR), np.float32) / 255
    x0, y0 = W // 2 - w // 2, 250 + (840 - h) // 2
    yy, xx = np.mgrid[0:H:4, 0:W:4].astype(np.float32)
    gl = np.exp(-(((xx - 540) / 620) ** 2 + ((yy - 670) / 560) ** 2)) * 0.12
    gl = np.asarray(Image.fromarray(gl, 'F').resize((W, H), Image.BILINEAR), np.float32)
    f = f + gl[..., None] * (STEEL * 0.4 + CRIMSON * 0.6)
    f[y0 - 3:y0 + h + 3, x0 - 3:x0 + w + 3] = STEEL * 0.18
    f[y0:y0 + h, x0:x0 + w] = a * p + f[y0:y0 + h, x0:x0 + w] * (1 - p)
    return f


def render_scene(name, t, lt):
    if name in ('split', 'vs', 'normal', 'take'):
        f = split_bg(t)
        if name == 'normal':
            f = f * 0.8 + GRAPHITE * 0.2
        return f
    if name == 'atmo':
        return grade(get('A').render(lt + 0.6), sat=0.6, contrast=0.22, exposure=1.0)
    if name == 'forum':
        return forum_scene(t, lt)
    if name == 'final':
        return R5.tomorrow_bg(t, 5 + lt) * 0.9


# ------------------------------------------------------------------ hero
from scipy.io import wavfile


def voice_env7():
    n = int(DUR * FPS) + 2
    e = np.zeros(n)
    for c, at in VOICE:
        sr, x = wavfile.read(f"{WD}/tts7/{c}.wav")
        x = x.astype(np.float32)
        if x.ndim > 1:
            x = x.mean(1)
        if np.abs(x).max() > 2:
            x /= 32768.0
        hop = int(sr * TEMPO / FPS)
        for k in range(len(x) // hop):
            j = int(round(at * FPS)) + k
            if j < n:
                e[j] = max(e[j], np.sqrt((x[k * hop:(k + 1) * hop] ** 2).mean()))
    e = gaussian_filter(e / (e.max() + 1e-6), 0.8)
    return np.clip(e * 1.6, 0, 1)


VENV = voice_env7()


def hero_x(t):
    def cen(tt):
        return 540 if (tt < T_READ or tt >= T_FINAL) else 760
    a = cen(t)
    for tb in (T_READ, T_FINAL):
        if tb - 0.3 <= t < tb + 0.3:
            k = ss(tb - 0.3, tb + 0.3, t)
            return cen(tb - 1) * (1 - k) + cen(tb + 1) * k
    return a


def hero(f, t, i):
    pose = [p for ts, p in POSES if t >= ts][-1]
    t0 = [ts for ts, p in POSES if t >= ts][-1]
    a, headx, sm = R6.hero_img(pose)
    ve = VENV[min(i, len(VENV) - 1)]
    enter = ease_out((t - 0.05) / 0.45)
    pop = math.exp(-(t - t0) * 11) * 0.06 if t0 > 0 else 0.0
    breath = 5 * math.sin(2 * math.pi * 0.28 * t)
    scale = 1 + pop + 0.012 * ve
    if t >= T_FINAL:  # closer to camera at the question
        scale *= 1 + 0.12 * ease_out((t - T_FINAL) / 0.5)
    h, w = a.shape[:2]
    im = Image.fromarray((a * 255).astype(np.uint8), 'RGBA')
    if abs(scale - 1) > 0.002:
        im = im.resize((int(w * scale), int(h * scale)), Image.BILINEAR)
        sm2 = np.asarray(Image.fromarray(sm.astype(np.float32), 'F').resize((im.width, im.height), Image.BILINEAR), np.float32)
    else:
        sm2 = sm
    a2 = np.asarray(im, np.float32) / 255
    h2, w2 = a2.shape[:2]
    x0 = int(hero_x(t) - headx * scale)
    y0 = int(H + 25 - h2 + breath - 10 * ve + 650 * (1 - enter))
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(W, x0 + w2), min(H, y0 + h2)
    if yb <= ya or xb <= xa:
        return f
    sub = a2[ya - y0:yb - y0, xa - x0:xb - x0]
    shd = sm2[ya - y0:yb - y0, xa - x0:xb - x0, None]
    f[ya:yb, xa:xb] *= 1 - 0.55 * np.clip(shd * 1.4, 0, 1)
    al = sub[..., 3:4]
    f[ya:yb, xa:xb] = f[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
    return f


# ------------------------------------------------------------------ overlays
def overlays(f, t):
    if t < T_READ:
        f = streams(f, t, op=ease_out(t / 0.4))
        f = glitch_title(f, 'ОДИН СЕРВЕР.', 110, STEEL_T, 540, 150, t, 0.05, T_READ)
        f = glitch_title(f, 'ТИСЯЧІ ПОГЛЯДІВ.', 96, CRIMSON_T, 540, 265, t, wt('поглядів') - 0.05, T_READ)
    if T_READ <= t < T_NORMAL:
        f = over(f, text_img('ВАШІ КОМЕНТАРІ', 'oswald', 80, 'Bold', 6), 540, 200, ease_out((t - T_READ) / 0.3), shadow=0.6)
        f = over(f, text_img('СПРАВЖНІ КОМЕНТАРІ ПІД НАШИМИ РОЛИКАМИ', 'inter', 22, 'Medium', 4, (170, 176, 182)), 540, 270, ease_out((t - T_READ) / 0.3))
        f = vs_scene(f, t)
    if T_NORMAL <= t < T_TAKE:
        f = streams(f, t, op=0.25, speed=30)
        f = glitch_title(f, 'І ЦЕ', 130, STEEL_T, 540, 470, t, T_NORMAL + 0.05, T_TAKE)
        f = glitch_title(f, 'НОРМАЛЬНО', 150, CRIMSON_T, 540, 640, t, wt('нормально') - 0.05, T_TAKE)
    if T_TAKE <= t < T_ATMO:
        lt = t - T_TAKE
        blow = ss(T_NOTALL, T_NOTALL + 0.5, t)
        allc = LEFT[:4] + RIGHT[:4]
        for k, (n, c) in enumerate(allc):
            ta = T_TAKE + 0.1 + k * 0.28
            if t < ta:
                continue
            p = ease_out((t - ta) / 0.2)
            ang = (k * 2.4) % 6.28
            col_ = 0 if k < 4 else 1
            x = (285 if col_ == 0 else 800) + math.cos(ang) * 1400 * blow ** 2
            y = 360 + (k % 4) * 175 + col_ * 60 + math.sin(ang) * 1400 * blow ** 2
            im = card(n, c, 400, 27, (120, 150, 190) if k < 4 else CRIMSON_T)
            f = over(f, im, x, y, p * (1 - blow))
            # "прочитано" stamp
            if t > ta + 0.35:
                q = ease_out((t - ta - 0.35) / 0.15) * (1 - blow)
                st = text_img('✓ ПРОЧИТАНО', 'inter', 22, 'Bold', 3, CRIMSON_T) if False else text_img('ПРОЧИТАНО', 'inter', 22, 'Bold', 3, CRIMSON_T)
                f = over(f, st, x + im.width / 2 - st.width / 2 - 10, y - im.height / 2 + 14, q)
        if t >= T_NOTALL - 0.05:
            f = glitch_title(f, 'НЕ ВСЕ', 200, STEEL_T, 540, 520, t, T_NOTALL - 0.05, T_ATMO)
            f = glitch_title(f, 'ПІДРЯД', 230, CRIMSON_T, 540, 740, t, T_NOTALL + 0.25, T_ATMO)
    if T_ATMO <= t < T_FORUM:
        f = glitch_title(f, 'ВДОСКОНАЛИТИ DAYZ', 104, STEEL_T, 540, 340, t, wt('вдосконалити') - 0.05, T_FORUM)
        f = glitch_title(f, 'НЕ ВТРАТИВШИ СУТНОСТІ', 76, CRIMSON_T, 540, 460, t, wt('втративши') - 0.05, T_FORUM, var='SemiBold')
    if T_FORUM <= t < T_FINAL:
        a = ease_out((t - T_FORUM) / 0.3) * (1 - ss(T_FINAL - 0.2, T_FINAL, t))
        f = over(f, text_img('РОЗДІЛ ПРОПОЗИЦІЙ У DISCORD', 'oswald', 66, 'Bold', 4), 540, 150, a)
        f = over(f, text_img('КОНЦЕПТ  ·  ФІНАЛЬНИЙ ВИГЛЯД МОЖЕ ВІДРІЗНЯТИСЯ', 'inter', 22, 'Medium', 4, (160, 166, 172)), 540, 210, a)
    if t >= T_FINAL:
        f = glitch_title(f, 'А ЩО ДОДАВ', 150, STEEL_T, 540, 300, t, T_FINAL + 0.05)
        f = glitch_title(f, 'БИ ТИ?', 210, CRIMSON_T, 540, 480, t, wt('механіку') - 0.05)
        ti = wt('Пиши')
        if t >= ti - 0.1:
            a = ease_out((t - ti + 0.1) / 0.3)
            bw, bh = 900, 96
            im = Image.new('RGBA', (bw + 20, bh + 20), (0, 0, 0, 0))
            d = ImageDraw.Draw(im)
            d.rounded_rectangle([10, 10, bw + 10, bh + 10], 48, fill=(240, 241, 243, 255))
            full = 'Моя ідея: '
            n = int(min(len(full), max(0, t - ti) * 14))
            txt = full[:n]
            cur = '|' if int(t * 2.5) % 2 == 0 else ''
            if n == 0:
                d.text((50, (bh + 20) / 2), 'Додати коментар...', font=font('inter', 34, 'Regular'), fill=(150, 153, 160, 255), anchor='lm')
            else:
                d.text((50, (bh + 20) / 2), txt + cur, font=font('inter', 34, 'SemiBold'), fill=(22, 23, 26, 255), anchor='lm')
            f = over(f, im, 540, 680, a, scale=0.9 + 0.1 * a, shadow=0.6)
            f = over(f, text_img('ПИШИ В КОМЕНТАРЯХ  ↓', 'inter', 36, 'Bold', 6, CRIMSON_T), 540, 790, a * (0.7 + 0.3 * math.cos((t - ti) * 6)))
        tr = wt('читаємо', 38)
        if t >= tr - 0.05:
            f = glitch_title(f, 'МИ ЧИТАЄМО!', 92, STEEL_T, 540, 900, t, tr - 0.05)
    return f


def disclaimer(f, t):
    if any(a <= t < b and n in GEN for n, a, b in SCHED):
        f = over(f, text_img('Художня візуалізація · не є ігровим процесом', 'inter', 24, 'Regular', 1, (200, 205, 210)), 540, 120, 0.45)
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
            f = f + (1 - (t - th) / 0.12) * 0.2
    f = f * VIG + GRAPHITE * (1 - VIG) * 0.6
    f = f + GRAIN[i % len(GRAIN)][..., None] * 0.018
    if t < 0.1:
        f = f * ss(0.0, 0.1, t)
    f = overlays(f, t)
    R4.HITS = HITS
    f = R4.punch(f, t)
    f = hero(f, t, i)
    if t < wt('читаємо', 38) - 0.05:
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
