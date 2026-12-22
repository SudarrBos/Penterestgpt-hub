"""AZOVSTAL | DEV UPDATE 01 (video 24) — 1080x1920, 60 fps.
Real gameplay only where gameplay is shown; Peek Door = schematic (labelled СХЕМА); Location HUD = text mention only.
python3 render24.py still 1.0 5.0 | full 4"""
import numpy as np, math, sys, os, subprocess, json
from PIL import Image, ImageDraw, ImageFilter, ImageFont
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gfx import font, W, H
from render3 import over, logo_frame

WD = "/tmp/claude-0/s/971302904775/scratchpad"
OUT = f"{WD}/out24" + os.environ.get('SUFFIX', '')
FR = f"{WD}/ep06/fr"            # owner's door playtest, 1280x720 @30, active area y 86..622
SRCFPS = 30
FPS = 60
VO = json.load(open(f"{WD}/ep09/vo.json"))
WORDS = VO['words']
DUR = 35.0
GOLD_HI, GOLD_LO = (255, 228, 160), (186, 136, 58)
GOLD = (222, 182, 104)
WHITE = (240, 241, 244)
MUTED = (150, 152, 160)
UNB = f"{WD}/fonts2"

# scenes
T_DOOR, T_PEEK, T_HUD, T_FIN = 6.2, 10.6, 17.6, 26.0


def cl(x, a=0.0, b=1.0): return max(a, min(b, x))
def ease(u): u = cl(u); return u * u * (3 - 2 * u)
def eo(u): u = cl(u); return 1 - (1 - u) ** 3
def eob(u):
    u = cl(u); c1 = 1.4; c3 = c1 + 1
    return 1 + c3 * (u - 1) ** 3 + c1 * (u - 1) ** 2


def wt(word, after=0.0):
    for w, a, b in WORDS:
        if a >= after and w.strip(',.:—').lower() == word.strip(',.:—').lower():
            return a
    raise KeyError(word)


_C = {}
def cache(k, fn):
    if k not in _C:
        _C[k] = fn()
    return _C[k]


def ufont(size, w=800):
    return cache(('uf', size, w), lambda: ImageFont.truetype(f"{UNB}/Unbounded-{w}.ttf", size))


def text_rgba(txt, f, col=WHITE, tracking=0, pad=20):
    tw = sum(f.getlength(c) for c in txt) + tracking * (len(txt) - 1)
    asc, desc = f.getmetrics()
    im = Image.new('RGBA', (int(tw + pad * 2), asc + desc + pad * 2), (0, 0, 0, 0))
    d = ImageDraw.Draw(im); x = pad
    for c in txt:
        d.text((x, pad), c, font=f, fill=col + (255,)); x += f.getlength(c) + tracking
    return im


def gold_text(txt, size, w=800, tracking=0, glow=0.5):
    def mk():
        m = text_rgba(txt, ufont(size, w), (255, 255, 255), tracking, pad=30)
        a = np.asarray(m, np.float32)[..., 3] / 255
        h, ww = a.shape
        yy = np.linspace(0, 1, h, dtype=np.float32)[:, None, None]
        hi = np.array(GOLD_HI, np.float32) / 255; lo = np.array(GOLD_LO, np.float32) / 255
        g = hi * (1 - yy) + lo * yy
        g = np.broadcast_to(g, (h, ww, 3)).copy()
        up = np.clip(a - np.roll(a, 2, 0), 0, 1)
        g = np.clip(g + up[..., None] * 0.25, 0, 1)
        out = np.dstack([g, a])
        if glow > 0:
            gl = np.asarray(Image.fromarray((a * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(14)), np.float32) / 255 * glow
            col = np.array([1.0, 0.72, 0.30], np.float32)
            al = np.clip(a + gl * (1 - a), 0, 1)
            rgb = (g * a[..., None] + col * (gl * (1 - a))[..., None]) / np.maximum(al, 1e-4)[..., None]
            out = np.dstack([rgb, al])
        return Image.fromarray((np.clip(out, 0, 1) * 255).astype(np.uint8), 'RGBA')
    return cache(('gold', txt, size, w, tracking, glow), mk)


def silver_text(txt, size, w=900, tracking=6):
    def mk():
        m = text_rgba(txt, ufont(size, w), (255, 255, 255), tracking, pad=30)
        a = np.asarray(m, np.float32)[..., 3] / 255
        h, ww = a.shape
        yy = np.linspace(0, 1, h, dtype=np.float32)[:, None]
        g = np.interp(yy, [0, 0.4, 0.52, 0.6, 1], [1.0, 0.86, 0.6, 0.78, 0.66])
        rgb = np.dstack([g * 0.95, g * 0.96, g * 0.99]) * np.ones((1, ww, 1), np.float32)
        up = np.clip(a - np.roll(a, 3, 0), 0, 1); dn = np.clip(a - np.roll(a, -3, 0), 0, 1)
        rgb = np.clip(rgb + up[..., None] * 0.25 - dn[..., None] * 0.3, 0, 1)
        return Image.fromarray((np.dstack([rgb, a]) * 255).astype(np.uint8), 'RGBA')
    return cache(('silver', txt, size, w, tracking), mk)


def plain(txt, size, col=WHITE, w=700, tracking=0):
    return cache(('pl', txt, size, col, w, tracking), lambda: text_rgba(txt, ufont(size, w), col, tracking))


def inter(txt, size, col=WHITE, var='SemiBold'):
    def mk():
        f = font('inter', size, var)
        im = Image.new('RGBA', (int(f.getlength(txt)) + 40, int(size * 1.5) + 20), (0, 0, 0, 0))
        ImageDraw.Draw(im).text((20, 10), txt, font=f, fill=col + (255,))
        return im
    return cache(('in', txt, size, col, var), mk)


def chip(txt, dot=None, gold=True):
    def mk():
        f = font('inter', 22, 'SemiBold')
        tw = sum(f.getlength(c) for c in txt) + 3 * (len(txt) - 1)
        x0 = 44 if dot else 22
        w = int(tw + x0 + 24); h = 46
        im = Image.new('RGBA', (w, h), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, w - 1, h - 1], 23, fill=(14, 14, 16, 215), outline=(GOLD + (150,)) if gold else (90, 92, 98, 160), width=2)
        if dot:
            d.ellipse([20, 16, 34, 30], fill=dot + (255,))
        x = x0
        for c in txt:
            d.text((x, 10), c, font=f, fill=(222, 214, 196, 255)); x += f.getlength(c) + 3
        return im
    return cache(('chip', txt, dot, gold), mk)


# ------------------------------------------------------------------ background: graphite + gold dust + glow
def _bg():
    yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
    base = np.array([0.055, 0.056, 0.062], np.float32)
    d = np.sqrt(((xx - W / 2) / W) ** 2 + ((yy - H * 0.42) / H) ** 2)
    f = base * (1.25 - 0.9 * np.clip(d, 0, 1))[..., None]
    r = np.random.default_rng(3)
    n = r.standard_normal((H // 4, W // 4)).astype(np.float32)
    n = np.asarray(Image.fromarray(((n * 0.5 + 0.5).clip(0, 1) * 255).astype(np.uint8)).resize((W, H), Image.BICUBIC), np.float32) / 255
    return np.clip(f + (n[..., None] - 0.5) * 0.012, 0, 1)
BG = None
R = np.random.default_rng(11)
DUST = R.uniform(0, 1, (110, 5))


def background(t, glow_y=860, glow_k=0.22):
    global BG
    if BG is None:
        BG = _bg()
    f = BG.copy()
    yy, xx = np.ogrid[0:H, 0:W]
    g = np.exp(-(((xx - W / 2) / 520.0) ** 2 + ((yy - glow_y) / 640.0) ** 2)).astype(np.float32)[..., None]
    f = f + g * np.array([0.30, 0.21, 0.09], np.float32) * glow_k
    ov = Image.new('L', (W, H), 0); od = ImageDraw.Draw(ov)
    for x0, y0, sp, sz, ph in DUST:
        x = (x0 * W + 18 * math.sin(t * 0.4 + ph * 6)) % W
        y = (y0 * H - t * (12 + 30 * sp)) % H
        a = int(60 + 120 * (0.5 + 0.5 * math.sin(t * 1.3 + ph * 9)))
        r_ = 1 + 2.2 * sz
        od.ellipse([x - r_, y - r_, x + r_, y + r_], fill=a)
    m = np.asarray(ov.filter(ImageFilter.GaussianBlur(1.2)), np.float32)[..., None] / 255
    f = f + m * np.array([0.9, 0.72, 0.42], np.float32) * 0.35
    return f


VIG = None
def vignette(f, k=0.5):
    global VIG
    if VIG is None:
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        d = ((xx - W / 2) / (W * 0.65)) ** 2 + ((yy - H * 0.46) / (H * 0.55)) ** 2
        VIG = np.clip(1 - d * 0.7, 0, 1)[..., None] ** 1.2
    return f * (1 - k + k * VIG)


# ------------------------------------------------------------------ footage
_FC = {}
def src_frame(i):
    i = int(max(1, min(2648, i)))
    if i not in _FC:
        if len(_FC) > 16: _FC.pop(next(iter(_FC)))
        a = np.asarray(Image.open(f"{FR}/{i:05d}.jpg").convert('RGB'), np.float32) / 255
        _FC[i] = a
    return _FC[i]


def src_at(ts):
    x = ts * SRCFPS + 1
    i0 = math.floor(x); w = x - i0
    a = src_frame(i0)
    return a * (1 - w) + src_frame(i0 + 1) * w if w > 0.03 else a


def grade(a):
    lum = a.mean(-1, keepdims=True)
    a = lum + (a - lum) * 0.8
    a = np.clip((a - 0.5) * 1.12 + 0.5, 0, 1)
    a = a * np.array([1.02, 1.0, 0.95], np.float32) * 0.96
    return np.clip(a, 0, 1)


CARD_W, CARD_H = 1000, 760
def card_img(a, z=1.0, cx_src=640):
    """crop a 4:3-ish window from 1280x536 source and scale to the card"""
    sh = 536 / z; sw = sh * CARD_W / CARD_H
    x0 = cx_src - sw / 2; x0 = max(0, min(1280 - sw, x0)); y0 = (536 - sh) / 2
    im = Image.fromarray((a * 255).astype(np.uint8)).resize((CARD_W, CARD_H), Image.BICUBIC, box=(x0, y0, x0 + sw, y0 + sh))
    out = im.convert('RGBA')
    m = Image.new('L', (CARD_W * 2, CARD_H * 2), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, CARD_W * 2 - 1, CARD_H * 2 - 1], 52, fill=255)
    out.putalpha(m.resize((CARD_W, CARD_H), Image.LANCZOS))
    d = ImageDraw.Draw(out)
    d.rounded_rectangle([1, 1, CARD_W - 2, CARD_H - 2], 26, outline=GOLD + (120,), width=2)
    return out


def footage(f, ts, op, cy=880, z=1.0, cx_src=640, label='РЕАЛЬНИЙ ГЕЙМПЛЕЙ', rise=0.0):
    a = grade(src_at(ts))
    f = over(f, card_img(a, z, cx_src), W / 2, cy + rise, op, shadow=0.7)
    if label:
        c = chip(label, dot=(220, 52, 46))
        f = over(f, c, 80 + 40 + c.width / 2 - 40, cy - CARD_H / 2 + 50 + rise, op)
    return f


# ------------------------------------------------------------------ kinetic text
def kin(f, im, cx, cy, t, t0, t1=None, dur=0.5, rise=30, blur0=10, shadow=0.0):
    u = (t - t0) / dur
    if u <= 0: return f
    op = ease(u)
    if t1 is not None:
        op *= 1 - ease((t - t1) / 0.35)
    if op <= 0.001: return f
    return over(f, im, cx, cy + (1 - eo(u)) * rise, op, blur=(1 - ease(u)) * blur0, shadow=shadow)


def fitw(im, maxw=900):
    if im.width > maxw:
        im = im.resize((maxw, int(im.height * maxw / im.width)), Image.LANCZOS)
    return im


# captions (word-synced, gold accents)
ACC = {'AZOVSTAL.', 'зброю.', 'Peek', 'Door', 'привідчинити', 'засідки.'}
PARTIAL = os.environ.get('PARTIAL') == '1'   # partial-voice version: door scene has no VO, text shown fully lit
def captions(f, t, groups, y=1430, static=False):
    fnt = font('inter', 44, 'Bold')
    for gi, g in enumerate(groups):
        a, b = g[0][1] - 0.1, g[-1][2] + 0.35
        if gi + 1 < len(groups):
            b = min(b, groups[gi + 1][0][1] - 0.1)
        if not (a <= t <= b): continue
        op = ease((t - a) / 0.1) * (1 - ease((t - (b - 0.1)) / 0.1))
        sp = fnt.getlength(' ')
        tw = sum(fnt.getlength(w) for w, _, _ in g) + sp * (len(g) - 1)
        im = Image.new('RGBA', (int(tw + 60), 90), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        x = 30
        for w, wa, wb in g:
            on = static or t >= wa - 0.03
            col = (GOLD if w in ACC else WHITE) if on else (96, 98, 104)
            d.text((x, 18), w, font=fnt, fill=col + (255,)); x += fnt.getlength(w) + sp
        f = over(f, fitw(im, 960), W / 2, y, op, shadow=0.8)
    return f


def groups_between(t0, t1, breaks):
    gs, cur = [], []
    for w, a, b in WORDS:
        if t0 <= a < t1 and w != '—':
            cur.append((w, a, b))
            if w in breaks:
                gs.append(cur); cur = []
    if cur: gs.append(cur)
    return gs


GR_DOOR = groups_between(6.0, 10.6, {'відчинити,'})
GR_PEEK = groups_between(10.6, 17.6, {'дозволяє', 'їх', 'засідки.'})


# ------------------------------------------------------------------ scenes
def sc_intro(t):
    f = background(t, 760, 0.25 + 0.05 * math.sin(t * 1.2))
    # logo reveal with sweep
    al = ease((t - 0.2) / 0.8)
    if al > 0:
        lg = logo_frame(230, cl((t - 0.4) / 1.3) if t < 1.9 else None)
        f = over(f, lg, W / 2, 560 + (1 - eo((t - 0.2) / 0.9)) * 30, al * (1 - ease((t - 5.4) / 0.5)), blur=(1 - al) * 8, shadow=0.6)
    f = kin(f, chip('DEV UPDATE  ·  01'), W / 2, 730, t, 0.6, 5.6, rise=16)
    w1 = wt('Поки'); w2 = wt('бета-тестування,'); w3 = wt('ми'); w4 = wt('вдосконалювати')
    f = kin(f, plain('ПОКИ ВИ ЧЕКАЄТЕ', 46, WHITE, 800, 2), W / 2, 880, t, w1 - 0.1, 5.7)
    f = kin(f, fitw(gold_text('НА БЕТА-ТЕСТ', 74, 900, 2)), W / 2, 975, t, w2 - 0.1, 5.7, rise=40)
    f = kin(f, plain('МИ ПРОДОВЖУЄМО', 46, WHITE, 800, 2), W / 2, 1110, t, w3 - 0.05, 5.7)
    f = kin(f, plain('ВДОСКОНАЛЮВАТИ', 46, WHITE, 800, 2), W / 2, 1180, t, w4 - 0.1, 5.7)
    f = kin(f, fitw(silver_text('AZOVSTAL', 92, 900, 8), 900), W / 2, 1300, t, wt('AZOVSTAL.') - 0.1, 5.7, rise=40, shadow=0.5)
    return f


def sc_door(t):
    u = t - T_DOOR
    f = background(t, 880, 0.18)
    op = ease(u / 0.4) * (1 - ease((t - (T_PEEK - 0.3)) / 0.3))
    ts = 13.05 + u * 0.98                          # one continuous real take: raise rifle -> open door -> enter
    f = footage(f, ts, op, 880, 1.0 + 0.04 * u / 4.4, 660, rise=(1 - eo(u / 0.5)) * 30)
    f = kin(f, plain('ТАКТИЧНА ВЗАЄМОДІЯ', 34, GOLD, 800, 4), W / 2, 400, t, T_DOOR + 0.1, T_PEEK - 0.3, rise=14)
    f = captions(f, t, GR_DOOR, static=PARTIAL)
    return f


def door_plan(t, mode, ang_t0, ang_t1, ang_max, reveal_t=None):
    """schematic top-down plan (not a game UI): wall + hinged door + player + optional view cone."""
    S2 = 2; w, h = 440, 400
    im = Image.new('RGBA', (w * S2, h * S2), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    def P(x, y): return (x * S2, y * S2)
    d.rounded_rectangle([0, 0, w * S2 - 1, h * S2 - 1], 22 * S2, fill=(18, 18, 21, 230), outline=(GOLD + (90,)), width=2 * S2)
    # grid
    for gx in range(40, w, 40):
        d.line([P(gx, 14), P(gx, h - 14)], fill=(40, 40, 46, 255), width=1 * S2)
    for gy in range(40, h, 40):
        d.line([P(14, gy), P(w - 14, gy)], fill=(40, 40, 46, 255), width=1 * S2)
    # room walls (room above wall line y=230), doorway x 170..270
    wy = 230; col = (205, 207, 214, 255)
    d.line([P(40, wy), P(170, wy)], fill=col, width=8 * S2)
    d.line([P(270, wy), P(400, wy)], fill=col, width=8 * S2)
    d.line([P(40, 40), P(40, wy)], fill=col, width=8 * S2)
    d.line([P(400, 40), P(400, wy)], fill=col, width=8 * S2)
    d.line([P(40, 40), P(400, 40)], fill=col, width=8 * S2)
    # door angle
    k = ease((t - ang_t0) / max(0.01, ang_t1 - ang_t0))
    ang = ang_max * k
    hx, hy = 170, wy
    L = 100
    ex = hx + L * math.cos(math.radians(-ang)); ey = hy + L * math.sin(math.radians(-ang))
    # swing arc
    if ang > 1:
        d.arc([P(hx - L, hy - L)[0], P(hx - L, hy - L)[1], P(hx + L, hy + L)[0], P(hx + L, hy + L)[1]], -ang, 0, fill=(GOLD + (120,)), width=2 * S2)
    # player
    px, py = 250, 330
    # view cone through the gap
    if mode == 'peek' and k > 0.05:
        gx1, gy1 = ex, ey; gx2, gy2 = 270, wy
        far = 2.6
        c1 = (px + (gx1 - px) * far, py + (gy1 - py) * far); c2 = (px + (gx2 - px) * far, py + (gy2 - py) * far)
        cone = Image.new('RGBA', im.size, (0, 0, 0, 0)); cd = ImageDraw.Draw(cone)
        cd.polygon([P(px, py), P(*c1), P(*c2)], fill=(255, 205, 120, int(80 * k)))
        mk_ = Image.new('L', im.size, 0); ImageDraw.Draw(mk_).rectangle([P(44, 44), P(396, wy - 4)], fill=255)
        ImageDraw.Draw(mk_).rectangle([P(0, wy - 4), P(w, h)], fill=255)
        cone.putalpha(Image.fromarray(np.minimum(np.asarray(cone)[..., 3], np.asarray(mk_)).astype(np.uint8)))
        im.alpha_composite(cone); d = ImageDraw.Draw(im)
    if mode == 'full' and k > 0.05:
        cone = Image.new('RGBA', im.size, (0, 0, 0, 0)); cd = ImageDraw.Draw(cone)
        cd.polygon([P(px, py), P(130, 44), P(400, 44)], fill=(200, 205, 215, int(40 * k)))
        im.alpha_composite(cone); d = ImageDraw.Draw(im)
    d.line([P(hx, hy), P(ex, ey)], fill=(GOLD_HI + (255,)), width=7 * S2)
    d.ellipse([P(hx - 6, hy - 6), P(hx + 6, hy + 6)], fill=(GOLD + (255,)))
    d.ellipse([P(px - 16, py - 16), P(px + 16, py + 16)], fill=(236, 238, 242, 255))
    d.polygon([P(px - 8, py - 14), P(px + 8, py - 14), P(px, py - 32)], fill=(236, 238, 242, 255))
    if reveal_t is not None and t > reveal_t:
        a_ = ease((t - reveal_t) / 0.4)
        rx, ry = 345, 110
        r_ = 15 + 6 * (0.5 + 0.5 * math.sin((t - reveal_t) * 8))
        d.ellipse([P(rx - r_, ry - r_), P(rx + r_, ry + r_)], outline=(230, 70, 60, int(255 * a_)), width=3 * S2)
        d.ellipse([P(rx - 7, ry - 7), P(rx + 7, ry + 7)], fill=(230, 70, 60, int(255 * a_)))
    return im.resize((w, h), Image.LANCZOS)


def fkey():
    def mk():
        s = 92; im = Image.new('RGBA', (s + 12, s + 18), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([6, 12, s + 6, s + 16], 18, fill=(60, 46, 22, 255))
        d.rounded_rectangle([6, 4, s + 6, s + 6], 18, fill=(28, 28, 32, 255), outline=GOLD + (255,), width=3)
        f_ = ufont(44, 800); tw = f_.getlength('F')
        d.text((6 + (s - tw) / 2, 18), 'F', font=f_, fill=GOLD_HI + (255,))
        return im
    return cache('fkey', mk)


def sc_peek(t):
    u = t - T_PEEK
    f = background(t, 860, 0.24)
    out = 1 - ease((t - (T_HUD - 0.35)) / 0.35)
    f = kin(f, plain('01', 30, MUTED, 700, 6), W / 2, 330, t, T_PEEK, T_HUD - 0.35, rise=10)
    f = kin(f, fitw(gold_text('PEEK DOOR', 96, 900, 4)), W / 2, 420, t, wt('Peek') - 0.15, T_HUD - 0.35, rise=40)
    f = kin(f, plain('БІЛЬШЕ ТАКТИЧНИХ МОЖЛИВОСТЕЙ', 28, WHITE, 700, 3), W / 2, 520, t, wt('Peek') + 0.3, T_HUD - 0.35, rise=14)
    t_full0 = T_PEEK + 0.6
    t_peek0 = wt('привідчинити')
    pa = door_plan(t, 'full', t_full0 + 0.3, t_full0 + 1.3, 88)
    pb = door_plan(t, 'peek', t_peek0, t_peek0 + 0.9, 24, reveal_t=wt('засідки.') - 0.2)
    f = kin(f, pa, 285, 830, t, t_full0, T_HUD - 0.35, rise=24)
    f = kin(f, pb, 795, 830, t, t_full0 + 0.15, T_HUD - 0.35, rise=24)
    f = kin(f, plain('ЗВИЧАЙНЕ', 26, MUTED, 700, 3), 285, 1066, t, t_full0 + 0.2, T_HUD - 0.35, rise=8)
    f = kin(f, plain('ПОВНЕ ВІДКРИТТЯ', 22, MUTED, 700, 2), 285, 1104, t, t_full0 + 0.2, T_HUD - 0.35, rise=8)
    f = kin(f, plain('PEEK DOOR', 26, GOLD, 800, 3), 795, 1066, t, t_peek0 - 0.1, T_HUD - 0.35, rise=8)
    f = kin(f, plain('ЧАСТКОВЕ ВІДКРИТТЯ', 22, WHITE, 700, 2), 795, 1104, t, t_peek0 - 0.1, T_HUD - 0.35, rise=8)
    # F key
    ku = (t - (t_peek0 - 0.35)) / 0.3
    if ku > 0:
        press = 1 - 0.08 * math.exp(-((t - t_peek0) * 9) ** 2)
        f = over(f, fkey(), W / 2 - 150, 1225, ease(ku) * out, scale=(0.7 + 0.3 * eob(ku)) * press)
        f = kin(f, plain('ПРИВІДЧИНИТИ', 30, WHITE, 800, 3), W / 2 + 95, 1225, t, t_peek0 - 0.2, T_HUD - 0.35, rise=0, blur0=6)
    f = kin(f, chip('СХЕМА МЕХАНІКИ'), W / 2, 610, t, t_full0, T_HUD - 0.35, rise=8)
    f = captions(f, t, GR_PEEK)
    return f


def sc_hud(t):
    u = t - T_HUD
    f = background(t, 860, 0.2)
    D = T_FIN - T_HUD
    op = ease(u / 0.45) * (1 - ease((t - (T_FIN - 0.35)) / 0.35))
    if u < 6.6:
        ts = 23.40 + u * 0.56            # walking toward the settlement (real speed x0.56)
        cx = 640
    else:
        ts = 79.10 + (u - 6.6) * 0.7
        cx = 640
    f = footage(f, ts, op, 840, 1.02 + 0.05 * u / D, cx, label='РЕАЛЬНИЙ ГЕЙМПЛЕЙ', rise=(1 - eo(u / 0.5)) * 30)
    t_end = T_FIN - 0.35
    f = kin(f, plain('02', 30, MUTED, 700, 6), W / 2, 300, t, T_HUD, t_end, rise=10)
    f = kin(f, fitw(gold_text('LOCATION HUD', 84, 900, 3)), W / 2, 385, t, wt('Location') - 0.15, t_end, rise=40)
    ys = 1330
    items = [('Українські назви локацій', wt('назву')), ('Ігровий час', wt('котра')), ('Кінематографічна анімація', wt('грі.') + 0.25)]
    for k, (txt, t0) in enumerate(items):
        y = ys + k * 62
        a = ease((t - t0 + 0.1) / 0.4) * (1 - ease((t - t_end) / 0.35))
        if a > 0:
            f = over(f, cache(('bul',), lambda: Image.new('RGBA', (14, 14), GOLD + (255,))), 230, y + 2, a)
            f = over(f, inter(txt, 36, WHITE, 'SemiBold'), 250 + inter(txt, 36).width / 2, y, a)
    return f


def sc_final(t):
    u = t - T_FIN
    f = background(t, 760, 0.22 + 0.12 * ease((t - wt('AZOVSTAL.', 28)) / 1.0))
    t1 = wt('Увага'); t2 = wt('Власний'); t3 = wt('AZOVSTAL.', 28); t4 = wt('Розробка')
    out1 = t3 - 0.35
    f = kin(f, fitw(gold_text('УВАГА ДО ДЕТАЛЕЙ.', 64, 900, 1)), W / 2, 820, t, t1 - 0.1, out1, rise=36)
    f = kin(f, fitw(plain('ВЛАСНИЙ ХАРАКТЕР.', 62, WHITE, 900, 1)), W / 2, 930, t, t2 - 0.1, out1, rise=36)
    al = ease((t - t3 + 0.25) / 0.7)
    if al > 0:
        lg = logo_frame(240, cl((t - t3) / 1.2) if t - t3 < 1.4 else None)
        f = over(f, lg, W / 2, 620 + (1 - al) * 20, al, blur=(1 - al) * 6, shadow=0.6)
        f = over(f, fitw(silver_text('AZOVSTAL', 120, 900, 10), 920), W / 2, 850 + (1 - eo((t - t3 + 0.25) / 0.7)) * 24, al, shadow=0.5)
        f = over(f, plain('DAYZ  ·  DEV UPDATE', 24, GOLD, 700, 8), W / 2, 950, al)
        f[985:987, W // 2 - 150:W // 2 + 150] = f[985:987, W // 2 - 150:W // 2 + 150] * (1 - al) + np.array([0.87, 0.71, 0.41], np.float32) * al
    f = kin(f, plain('РОЗРОБКА ТРИВАЄ.', 44, WHITE, 800, 3), W / 2, 1060, t, t4 - 0.1, None, rise=20)
    def cta():
        f_ = font('inter', 30, 'SemiBold'); txt = 'Приєднуйся до Discord — посилання у профілі'
        w = int(f_.getlength(txt)) + 70; h = 72
        im = Image.new('RGBA', (w, h), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, w - 1, h - 1], 36, fill=(20, 19, 17, 235), outline=GOLD + (200,), width=2)
        d.text((35, 17), txt, font=f_, fill=(236, 230, 214, 255))
        return im
    f = kin(f, fitw(cache('cta', cta), 900), W / 2, 1270, t, t4 + 0.6, None, rise=16)
    return f


def frame(i):
    t = i / FPS
    if t < T_DOOR:
        f = sc_intro(t)
    elif t < T_PEEK:
        f = sc_door(t)
    elif t < T_HUD:
        f = sc_peek(t)
    elif t < T_FIN:
        f = sc_hud(t)
    else:
        f = sc_final(t)
    # soft white-gold flash on scene changes
    for tc in (T_DOOR, T_PEEK, T_HUD, T_FIN):
        dt = t - tc
        if 0 <= dt < 0.25:
            f = f + (1 - dt / 0.25) ** 2 * 0.06
    f = vignette(f, 0.45)
    if t < 0.35: f = f * ease(t / 0.35)
    if t > DUR - 0.7: f = f * (1 - ease((t - (DUR - 0.7)) / 0.7))
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


def worker(args):
    k, i0, i1 = args
    out = f"{OUT}/chunk_{k:02d}.mp4"
    p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                          '-c:v', 'libx264', '-preset', 'medium', '-crf', '15', '-pix_fmt', 'yuv420p', out], stdin=subprocess.PIPE)
    for i in range(i0, i1):
        p.stdin.write(frame(i).tobytes())
    p.stdin.close(); p.wait()
    return out


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if sys.argv[1] == 'still':
        for ts in sys.argv[2:]:
            tt = float(ts)
            Image.fromarray(frame(int(round(tt * FPS)))).save(f"{OUT}/still_{tt:05.2f}.jpg", quality=88)
    elif sys.argv[1] == 'full':
        from multiprocessing import Pool
        NF = int(round(DUR * FPS))
        nw = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        nch = nw * 4
        bounds = [(k, NF * k // nch, NF * (k + 1) // nch) for k in range(nch)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{OUT}/list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done', NF)
