
# ================================================================== VIDEO 22: «Зомбі у відпустці» — flat 2D cartoon (original illustrations)
import json as _json, random as _random
import zrig
VAR = os.environ.get('VAR', 'A')
OUT = f"{WD}/out22{VAR}"
SSx = 2
CW, CHh = W * SSx, H * SSx
AMB = (255, 196, 64)
REDC = (232, 70, 60)
SKY0, SKY1 = (12, 18, 38), (52, 72, 110)


def PP(x, y):
    return (x * SSx, y * SSx)


# ------------------------------------------------------------------ timeline per variant
if VAR == 'B':
    SH = [('village', 0.0), ('camp', 3.3), ('sip', 6.6), ('horizon', 8.9), ('phone', 12.1), ('walk', 14.9), ('hand', 16.7),
          ('screen', 18.3), ('eye', 21.7), ('panic', 22.7), ('final', 25.1)]
    DUR = 29.0
    T_RING = 13.6
    _vo = _json.load(open(f"{WD}/ep07/vo.json"))
    WORDS = [(a, b, w) for w, a, b in _vo['words']]
else:
    SH = [('village', 0.0), ('camp', 3.0), ('sip', 5.6), ('phone', 7.4), ('walk', 9.8), ('hand', 11.8), ('screen', 13.4),
          ('eye', 15.9), ('panic', 16.9), ('final', 19.3)]
    DUR = 23.0
    T_RING = 8.3
    WORDS = []
SHT = {n: t for n, t in SH}


def shot_at(t):
    i = max(k for k, s in enumerate(SH) if s[1] <= t + 1e-9)
    n, a = SH[i]
    b = SH[i + 1][1] if i + 1 < len(SH) else DUR
    return n, t - a, b - a


# ------------------------------------------------------------------ static layers (2x canvas)
def _grad(h, c0, c1):
    yy = np.linspace(0, 1, h, dtype=np.float32)[:, None, None]
    return np.array(c0, np.float32) * (1 - yy) + np.array(c1, np.float32) * yy


def sky_layer(horizon=1000, moon=(820, 430)):
    def mk():
        a = np.broadcast_to(_grad(CHh, SKY0, SKY1), (CHh, CW, 3)).copy()
        im = Image.fromarray(a.astype(np.uint8)).convert('RGBA')
        d = ImageDraw.Draw(im)
        r = _random.Random(4)
        for _ in range(220):
            x, y = r.uniform(0, W), r.uniform(0, horizon - 80)
            s = r.choice([1.2, 1.6, 2.2])
            al = int(r.uniform(90, 230))
            d.ellipse([PP(x - s, y - s), PP(x + s, y + s)], fill=(235, 240, 255, al))
        # moon glow
        g = Image.new('RGBA', im.size, (0, 0, 0, 0)); gd = ImageDraw.Draw(g)
        for k_, rr in enumerate((260, 200, 150, 110)):
            gd.ellipse([PP(moon[0] - rr, moon[1] - rr), PP(moon[0] + rr, moon[1] + rr)], fill=(170, 190, 230, 14 + k_ * 6))
        g = g.filter(ImageFilter.GaussianBlur(40))
        im.alpha_composite(g)
        d = ImageDraw.Draw(im)
        d.ellipse([PP(moon[0] - 62, moon[1] - 62), PP(moon[0] + 62, moon[1] + 62)], fill=(236, 238, 226, 255))
        for (dx, dy, rr) in ((-18, -10, 14), (16, 18, 9), (20, -22, 7)):
            d.ellipse([PP(moon[0] + dx - rr, moon[1] + dy - rr), PP(moon[0] + dx + rr, moon[1] + dy + rr)], fill=(214, 216, 206, 255))
        return im
    return cache(('sky', horizon, moon), mk)


def _pine(d, x, y, h, col, snow):
    w = h * 0.42
    for k_ in range(3):
        top = y - h + k_ * h * 0.26
        bot = y - h * 0.18 + k_ * h * 0.0 - (2 - k_) * h * 0.18
        ww = w * (0.55 + 0.25 * k_)
        d.polygon([PP(x, top), PP(x + ww, bot), PP(x - ww, bot)], fill=col)
        d.polygon([PP(x, top), PP(x + ww * 0.45, top + (bot - top) * 0.45), PP(x - ww * 0.45, top + (bot - top) * 0.45)], fill=snow)
    d.rectangle([PP(x - h * 0.03, y - h * 0.2), PP(x + h * 0.03, y)], fill=col)


def _house(d, x, y, w, h, col, roof, snow, win, lit=True):
    d.rectangle([PP(x, y - h), PP(x + w, y)], fill=col)
    d.polygon([PP(x - w * 0.08, y - h), PP(x + w * 0.5, y - h - w * 0.42), PP(x + w * 1.08, y - h)], fill=roof)
    d.polygon([PP(x - w * 0.08, y - h), PP(x + w * 0.5, y - h - w * 0.42), PP(x + w * 1.08, y - h), PP(x + w * 0.5, y - h - w * 0.32)], fill=snow)
    for k_ in range(2):
        wx = x + w * (0.2 + 0.42 * k_)
        d.rectangle([PP(wx, y - h * 0.68), PP(wx + w * 0.2, y - h * 0.38)], fill=win if (lit and k_ != 1) else (34, 40, 58))
    d.rectangle([PP(x + w * 0.66, y - h - w * 0.3), PP(x + w * 0.76, y - h - w * 0.12)], fill=col)


def village_layer(horizon=1000, lights=True):
    def mk():
        im = Image.new('RGBA', (CW, CHh), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        r = _random.Random(9)
        # far forest band
        for x in range(-20, W + 40, 26):
            _pine(d, x + r.uniform(-8, 8), horizon - 40, r.uniform(90, 150), (24, 34, 54, 255), (88, 104, 136, 255))
        # houses
        for (x, w, h) in ((60, 190, 120), (300, 160, 104), (690, 210, 130), (930, 170, 110)):
            _house(d, x, horizon + 6, w, h, (36, 44, 66, 255), (30, 36, 54, 255), (196, 210, 232, 255), (255, 188, 96, 255), lights)
        # church-like dome far left (generic village silhouette)
        d.rectangle([PP(500, horizon - 130), PP(540, horizon - 10)], fill=(30, 38, 58, 255))
        d.ellipse([PP(494, horizon - 170), PP(546, horizon - 118)], fill=(30, 38, 58, 255))
        d.line([PP(520, horizon - 200), PP(520, horizon - 166)], fill=(30, 38, 58, 255), width=6)
        # power poles + sagging wires
        for x in (180, 560, 940):
            d.line([PP(x, horizon + 30), PP(x, horizon - 230)], fill=(20, 24, 36, 255), width=10)
            d.line([PP(x - 30, horizon - 214), PP(x + 30, horizon - 214)], fill=(20, 24, 36, 255), width=8)
        for (x0, x1) in ((180, 560), (560, 940)):
            pts = [PP(x0 + (x1 - x0) * u, horizon - 214 + 36 * math.sin(math.pi * u)) for u in np.linspace(0, 1, 30)]
            d.line(pts, fill=(20, 24, 36, 255), width=3)
        # snow ground
        g = _grad(CHh - horizon * SSx, (168, 186, 216), (222, 230, 244))
        snow = Image.fromarray(np.broadcast_to(g, (g.shape[0], CW, 3)).astype(np.uint8)).convert('RGBA')
        im.alpha_composite(snow, (0, horizon * SSx))
        d = ImageDraw.Draw(im)
        for _ in range(26):
            x, y = r.uniform(-100, W + 100), r.uniform(horizon + 40, H)
            ww = r.uniform(140, 380)
            d.ellipse([PP(x - ww, y - ww * 0.08), PP(x + ww, y + ww * 0.08)], fill=(236, 242, 252, 110))
            d.ellipse([PP(x - ww * 0.8, y + ww * 0.05), PP(x + ww * 0.8, y + ww * 0.12)], fill=(150, 170, 206, 70))
        # fence posts
        for x in range(40, W, 70):
            d.rectangle([PP(x, horizon + 18), PP(x + 10, horizon + 64)], fill=(46, 40, 40, 255))
        d.line([PP(30, horizon + 34), PP(W, horizon + 34)], fill=(46, 40, 40, 255), width=8)
        return im
    return cache(('vil', horizon, lights), mk)


def world(horizon=1000):
    def mk():
        im = sky_layer(horizon).copy()
        im.alpha_composite(village_layer(horizon))
        return im
    return cache(('world', horizon), mk)


# ------------------------------------------------------------------ fire
def fire(d, x, y, s, t):
    # stones
    for k_ in range(9):
        a = math.pi * (k_ / 8.0)
        sxp, syp = x + math.cos(a) * 92 * s - 0, y + 14 * s + math.sin(a) * 10 * s
        d.ellipse([PP(sxp - 22 * s, syp - 14 * s), PP(sxp + 22 * s, syp + 14 * s)], fill=(86, 90, 104, 255), outline=(30, 32, 40, 255), width=4)
    # logs
    for ang in (-18, 18):
        r_ = math.radians(ang)
        dx, dy = math.cos(r_) * 80 * s, math.sin(r_) * 22 * s
        d.line([PP(x - dx, y + dy), PP(x + dx, y - dy)], fill=(30, 20, 14, 255), width=int(34 * s * SSx))
        d.line([PP(x - dx, y + dy), PP(x + dx, y - dy)], fill=(104, 64, 38, 255), width=int(26 * s * SSx))
    # flames: 3 layers of tongues
    for layer, (col, hk, wk) in enumerate((((214, 64, 30, 235), 1.0, 1.0), ((248, 138, 40, 245), 0.72, 0.72), ((255, 222, 120, 255), 0.42, 0.45))):
        pts = []
        n = 7
        for i in range(n + 1):
            u = i / n
            xx = x + (u - 0.5) * 150 * s * wk
            hh = (0.35 + 0.65 * math.sin(math.pi * u)) * 190 * s * hk
            hh *= 0.82 + 0.18 * math.sin(t * (9 + layer * 3) + i * 1.9) + 0.1 * math.sin(t * 17 + i * 3.1)
            sway = 10 * s * math.sin(t * 5 + i)
            pts.append((xx + sway, y - hh))
            if i < n:
                pts.append((xx + 75 * s * wk / n + sway * 0.5, y - hh * 0.55))
        poly = [PP(x - 78 * s * wk, y + 4 * s)] + [PP(*p) for p in pts] + [PP(x + 78 * s * wk, y + 4 * s)]
        d.polygon(poly, fill=col)


def sparks(d, x, y, s, t, n=14):
    for i in range(n):
        ph = (t * 0.7 + i / n) % 1.0
        xx = x + math.sin(i * 7.3 + t * 2) * 60 * s * ph
        yy = y - 160 * s - ph * 420 * s
        r_ = 3.5 * s * (1 - ph)
        d.ellipse([PP(xx - r_, yy - r_), PP(xx + r_, yy + r_)], fill=(255, 200, 90, int(255 * (1 - ph))))


def steam(d, x, y, s, t, n=3):
    for i in range(n):
        ph = (t * 0.45 + i / n) % 1.0
        xx = x + math.sin(ph * 6 + i) * 14 * s
        yy = y - ph * 120 * s
        r_ = (8 + ph * 18) * s
        d.ellipse([PP(xx - r_, yy - r_), PP(xx + r_, yy + r_)], fill=(240, 244, 250, int(90 * (1 - ph))))


def log_seat(d, x, y, w, s=1.0):
    d.rounded_rectangle([PP(x - w / 2, y - 22 * s), PP(x + w / 2, y + 22 * s)], int(22 * s * SSx), fill=(92, 58, 36, 255), outline=(26, 18, 14, 255), width=5)
    d.ellipse([PP(x + w / 2 - 26 * s, y - 22 * s), PP(x + w / 2 + 14 * s, y + 22 * s)], fill=(168, 120, 76, 255), outline=(26, 18, 14, 255), width=5)
    d.rounded_rectangle([PP(x - w / 2 + 6, y - 22 * s), PP(x + w / 2 - 10, y - 12 * s)], int(6 * s * SSx), fill=(236, 242, 250, 255))


def snow_cap(d, x, y, w):
    d.ellipse([PP(x - w / 2, y - 10), PP(x + w / 2, y + 10)], fill=(236, 242, 252, 255))


# ------------------------------------------------------------------ post (1x numpy)
def to_np(im):
    return np.asarray(im.convert('RGB').resize((W, H), Image.LANCZOS), np.float32) / 255


def cam(im, cx, cy, z):
    """crop a 2x canvas around (cx,cy) in 1x units with zoom z (>=1)."""
    w, h = CW / z, CHh / z
    x0 = cl(cx * SSx - w / 2, 0, CW - w); y0 = cl(cy * SSx - h / 2, 0, CHh - h)
    return np.asarray(im.convert('RGB').resize((W, H), Image.LANCZOS, box=(x0, y0, x0 + w, y0 + h)), np.float32) / 255


def warm_glow(f, x, y, r, k):
    return glow_disc(f, x, y, r, np.array([1.0, 0.55, 0.22], np.float32), k)


_FL = None


def snowfall(f, t, n=170, op=0.85, wind=30, big=1.0):
    global _FL
    if _FL is None:
        r = np.random.default_rng(3)
        _FL = dict(x=r.uniform(0, W, 400), y=r.uniform(0, H, 400), v=r.uniform(50, 140, 400), s=r.uniform(1.4, 4.4, 400), ph=r.uniform(0, 6, 400))
    ov = Image.new('RGBA', (W, H), (0, 0, 0, 0)); d = ImageDraw.Draw(ov)
    for i in range(n):
        y = (_FL['y'][i] + t * _FL['v'][i]) % (H + 20) - 10
        x = (_FL['x'][i] + t * wind + 18 * math.sin(t * 1.3 + _FL['ph'][i])) % (W + 20) - 10
        s = _FL['s'][i] * big
        d.ellipse([x - s, y - s, x + s, y + s], fill=(245, 248, 255, int(220 * op)))
    a = np.asarray(ov, np.float32) / 255
    return f * (1 - a[..., 3:]) + a[..., :3] * a[..., 3:]


def vignette(f, k=0.55):
    def mk():
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        dd = np.sqrt(((xx - W / 2) / (W * 0.6)) ** 2 + ((yy - H / 2) / (H * 0.6)) ** 2)
        return np.clip(1 - k * np.clip(dd - 0.4, 0, 1) ** 1.4, 0, 1)[..., None]
    return f * cache(('vig22', k), mk)


# ------------------------------------------------------------------ characters: front close-up face
def face_front(d, cx, cy, r, t, eyes=0.0, jaw=0.0, warm=0.6, brow=0.0, look=0.0, scarf=(150, 46, 46)):
    """big front-facing zombie head + shoulders. eyes: 0 closed(blissful) .. 1 open .. 2 shocked."""
    O = (18, 20, 24, 255)
    skin = zrig._lit((128, 150, 116), warm); skd = zrig._shade(skin, 0.82)
    coat = zrig._lit((74, 84, 64), warm)
    # shoulders / coat
    d.rounded_rectangle([PP(cx - r * 2.0, cy + r * 0.95), PP(cx + r * 2.0, cy + r * 3.4)], int(r * 0.9 * SSx), fill=coat + (255,), outline=O, width=8)
    d.polygon([PP(cx - r * 0.5, cy + r * 0.95), PP(cx, cy + r * 1.8), PP(cx + r * 0.5, cy + r * 0.95)], fill=zrig._shade(coat, 0.7) + (255,))
    sc = zrig._lit(scarf, warm)
    d.rounded_rectangle([PP(cx - r * 0.95, cy + r * 0.72), PP(cx + r * 0.95, cy + r * 1.22)], int(r * 0.25 * SSx), fill=sc + (255,), outline=O, width=7)
    # neck
    d.rectangle([PP(cx - r * 0.42, cy + r * 0.5), PP(cx + r * 0.42, cy + r * 0.85)], fill=skd + (255,))
    # ears
    for sxe in (-1, 1):
        d.ellipse([PP(cx + sxe * r * 0.98 - r * 0.2, cy - r * 0.1), PP(cx + sxe * r * 0.98 + r * 0.2, cy + r * 0.32)], fill=skd + (255,), outline=O, width=7)
    # head
    d.ellipse([PP(cx - r, cy - r * 1.12), PP(cx + r, cy + r * 0.92)], fill=skin + (255,))
    d.chord([PP(cx - r, cy - r * 1.12), PP(cx + r * 0.1, cy + r * 0.92)], 90, 270, fill=skd + (255,))
    d.ellipse([PP(cx - r, cy - r * 1.12), PP(cx + r, cy + r * 0.92)], outline=O, width=8)
    # hair tufts
    for i in range(9):
        a = math.radians(-160 + i * 17.5)
        q0 = (cx + math.cos(a) * r * 0.9, cy - r * 0.1 + math.sin(a) * r * 0.95)
        q1 = (cx + math.cos(a) * r * 1.12, cy - r * 0.1 + math.sin(a) * r * 1.2)
        d.line([PP(*q0), PP(*q1)], fill=(40, 36, 32, 255), width=9)
    # scar with stitches
    d.line([PP(cx + r * 0.2, cy - r * 0.95), PP(cx + r * 0.62, cy - r * 0.48)], fill=(116, 46, 46, 255), width=6)
    for f_ in (0.25, 0.5, 0.75):
        px_ = cx + r * 0.2 + r * 0.42 * f_; py_ = cy - r * 0.95 + r * 0.47 * f_
        d.line([PP(px_ - r * 0.06, py_ + r * 0.05), PP(px_ + r * 0.06, py_ - r * 0.05)], fill=(116, 46, 46, 255), width=4)
    # eyes
    for sxe in (-1, 1):
        ex, ey = cx + sxe * r * 0.38, cy - r * 0.18
        er = r * 0.22 * (1 + 0.35 * max(0, eyes - 1))
        d.ellipse([PP(ex - er * 1.25, ey - er * 1.1), PP(ex + er * 1.25, ey + er * 1.1)], fill=(36, 42, 34, 255))
        if eyes < 0.15:  # blissful closed arcs
            d.arc([PP(ex - er, ey - er * 0.6), PP(ex + er, ey + er * 0.9)], 200, 340, fill=O, width=8)
        else:
            ir = er * min(1.0, 0.45 + 0.55 * min(eyes, 1)) * (1.05 if eyes > 1 else 0.85)
            d.ellipse([PP(ex - ir, ey - ir), PP(ex + ir, ey + ir)], fill=(236, 240, 204, 255))
            pr = ir * (0.42 if eyes <= 1 else 0.22)
            d.ellipse([PP(ex + look * ir * 0.3 - pr, ey - pr), PP(ex + look * ir * 0.3 + pr, ey + pr)], fill=(20, 20, 20, 255))
            if eyes < 1:
                lid = 1 - eyes
                d.rectangle([PP(ex - er * 1.3, ey - er * 1.2), PP(ex + er * 1.3, ey - er * 1.2 + er * 2.0 * lid)], fill=skin + (255,))
                d.line([PP(ex - er * 1.15, ey - er * 1.2 + er * 2.0 * lid), PP(ex + er * 1.15, ey - er * 1.2 + er * 2.0 * lid)], fill=O, width=6)
        d.line([PP(ex - er * 1.2, ey - er * 1.55 - brow * r * 0.12 + (sxe * r * 0.03 if brow < 0.5 else 0)),
                PP(ex + er * 1.2, ey - er * 1.55 - brow * r * 0.12 - (sxe * r * 0.03 if brow < 0.5 else 0))], fill=O, width=10)
    # nose
    d.polygon([PP(cx, cy - r * 0.02), PP(cx + r * 0.12, cy + r * 0.22), PP(cx - r * 0.1, cy + r * 0.24)], fill=skd + (255,), outline=O, width=5)
    # mouth
    mh = r * (0.06 + 0.3 * jaw)
    d.ellipse([PP(cx - r * 0.26, cy + r * 0.45 - mh / 2), PP(cx + r * 0.26, cy + r * 0.45 + mh / 2)], fill=(58, 20, 22, 255), outline=O, width=6)
    if jaw > 0.3:
        d.rectangle([PP(cx - r * 0.18, cy + r * 0.45 - mh / 2 + 3), PP(cx + r * 0.18, cy + r * 0.45 - mh / 2 + r * 0.06)], fill=(228, 222, 196, 255))
    return skin


def zombie_hand(d, x, y, s, warm=0.2, open_=1.0, ang=90):
    """hand reaching along direction ang (deg, 90 = down) from wrist point (x,y)."""
    O = (18, 20, 24, 255)
    skin = zrig._lit((128, 150, 116), warm)
    coat = zrig._lit((74, 84, 64), warm)
    r_ = math.radians(ang)
    ux, uy = math.cos(r_), math.sin(r_)
    nx, ny = -uy, ux
    # sleeve from far
    bx, by = x - ux * 900 * s, y - uy * 900 * s
    d.line([PP(bx, by), PP(x - ux * 30 * s, y - uy * 30 * s)], fill=O, width=int(150 * s * SSx))
    d.line([PP(bx, by), PP(x - ux * 30 * s, y - uy * 30 * s)], fill=coat + (255,), width=int(138 * s * SSx))
    cuff = (x - ux * 40 * s, y - uy * 40 * s)
    pts = [PP(cuff[0] + nx * 76 * s, cuff[1] + ny * 76 * s)]
    for k_ in range(7):
        u = k_ / 6
        jag = (14 if k_ % 2 else -6) * s
        pts.append(PP(cuff[0] + nx * (76 - 152 * u) * s + ux * jag, cuff[1] + ny * (76 - 152 * u) * s + uy * jag))
    d.line(pts, fill=O, width=8)
    # palm
    pc = (x + ux * 40 * s, y + uy * 40 * s)
    d.ellipse([PP(pc[0] - 62 * s, pc[1] - 62 * s), PP(pc[0] + 62 * s, pc[1] + 62 * s)], fill=skin + (255,), outline=O, width=8)
    # fingers
    for i, off in enumerate((-42, -14, 14, 42)):
        base = (pc[0] + nx * off * s + ux * 40 * s, pc[1] + ny * off * s + uy * 40 * s)
        L1 = (88 - abs(off) * 0.4) * s
        spread = math.radians((off / 42) * 12 * open_)
        cu = ux * math.cos(spread) - uy * math.sin(spread); cv = ux * math.sin(spread) + uy * math.cos(spread)
        bend = 1 - open_
        tip = (base[0] + cu * L1 * (1 - 0.45 * bend), base[1] + cv * L1 * (1 - 0.45 * bend) - 0)
        d.line([PP(*base), PP(*tip)], fill=O, width=int(36 * s * SSx))
        d.line([PP(*base), PP(*tip)], fill=skin + (255,), width=int(26 * s * SSx))
        d.ellipse([PP(tip[0] - 13 * s, tip[1] - 13 * s), PP(tip[0] + 13 * s, tip[1] + 13 * s)], fill=skin + (255,))
        d.ellipse([PP(tip[0] - 8 * s, tip[1] - 8 * s), PP(tip[0] + 8 * s, tip[1] + 8 * s)], fill=(70, 60, 50, 255))
    th = (pc[0] - nx * 70 * s + ux * 10 * s, pc[1] - ny * 70 * s + uy * 10 * s)
    d.line([PP(pc[0] - nx * 30 * s, pc[1] - ny * 30 * s), PP(*th)], fill=O, width=int(38 * s * SSx))
    d.line([PP(pc[0] - nx * 30 * s, pc[1] - ny * 30 * s), PP(*th)], fill=skin + (255,), width=int(28 * s * SSx))


def phone_img(w, lit, t=0.0, notif=0.0, big=False):
    """phone (portrait) as RGBA; notif 0..1 slides the AZOVSTAL card in."""
    h = int(w * 2.05)
    S4 = 2
    im = Image.new('RGBA', (w * S4, h * S4), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    rr = int(w * 0.16 * S4)
    d.rounded_rectangle([0, 0, w * S4 - 1, h * S4 - 1], rr, fill=(16, 18, 22, 255), outline=(60, 64, 72, 255), width=int(w * 0.02 * S4))
    m = int(w * 0.05 * S4)
    scr = [m, m, w * S4 - m, h * S4 - m]
    if lit <= 0.01:
        d.rounded_rectangle(scr, int(rr * 0.8), fill=(24, 28, 34, 255))
    else:
        g = _grad(scr[3] - scr[1], (40, 60, 110), (120, 70, 120))
        g = (g * lit + np.array([24, 28, 34], np.float32) * (1 - lit))
        sc = Image.fromarray(np.broadcast_to(g, (g.shape[0], scr[2] - scr[0], 3)).astype(np.uint8)).convert('RGBA')
        mk_ = Image.new('L', sc.size, 0); ImageDraw.Draw(mk_).rounded_rectangle([0, 0, sc.width - 1, sc.height - 1], int(rr * 0.8), fill=255)
        sd = ImageDraw.Draw(sc)
        # simple wallpaper: snowy hills (clipped to the screen)
        for k_, (yy, col) in enumerate(((0.72, (70, 90, 140)), (0.8, (150, 170, 210)))):
            sd.ellipse([-w * 0.3 * S4, sc.height * yy, sc.width + w * 0.3 * S4, sc.height + w * S4], fill=tuple(int(c * lit + 30 * (1 - lit)) for c in col) + (255,))
        im.paste(sc, (scr[0], scr[1]), mk_)
        d = ImageDraw.Draw(im)
    if notif > 0 and big:
        # notification card
        cw_ = scr[2] - scr[0] - 2 * m
        chh = int(cw_ * 0.52)
        y0 = int(scr[1] + w * 0.32 * S4 - (1 - eob(notif)) * (chh + w * 0.4 * S4))
        card = Image.new('RGBA', (cw_, chh), (0, 0, 0, 0)); cd = ImageDraw.Draw(card)
        cd.rounded_rectangle([0, 0, cw_ - 1, chh - 1], int(chh * 0.16), fill=(244, 246, 250, 240))
        ic = int(chh * 0.3)
        logo = a_logo(ic).resize((ic, ic), Image.LANCZOS) if False else None
        cd.rounded_rectangle([int(chh * 0.1), int(chh * 0.1), int(chh * 0.1) + ic, int(chh * 0.1) + ic], int(ic * 0.25), fill=(18, 20, 24, 255))
        lg = logo_frame(int(ic * 0.82)).convert('RGBA')
        card.alpha_composite(lg, (int(chh * 0.1 + (ic - lg.width) / 2), int(chh * 0.1 + (ic - lg.height) / 2)))
        f1 = font('inter', int(chh * 0.115), 'Bold'); f2 = font('inter', int(chh * 0.09), 'SemiBold')
        f3 = font('inter', int(chh * 0.2), 'ExtraBold'); f4 = font('inter', int(chh * 0.15), 'Bold')
        cd.text((int(chh * 0.1) + ic + int(chh * 0.08), int(chh * 0.12)), 'AZOVSTAL DAYZ', font=f1, fill=(20, 22, 26, 255))
        cd.text((int(chh * 0.1) + ic + int(chh * 0.08), int(chh * 0.27)), 'щойно', font=f2, fill=(120, 124, 132, 255))
        cd.text((int(chh * 0.1), int(chh * 0.47)), 'БЕТА-ТЕСТ', font=f3, fill=(20, 22, 26, 255))
        cd.text((int(chh * 0.1), int(chh * 0.72)), 'Старт: 25.12.2026', font=f4, fill=(200, 50, 44, 255))
        im.alpha_composite(card, (scr[0] + m, max(scr[1], y0)))
    return im.resize((w, h), Image.LANCZOS)


# ------------------------------------------------------------------ type
def title(f, l1, l2, t, t0, t1, y=330, c2=AMB, size=78):
    def mk(txt, col, sz):
        return cache(('t22', txt, col, sz), lambda: _stroke_text(txt, sz, col))
    if t < t0 or t > t1:
        return f
    a = ease(cl((t - t0) / 0.3)) * (1 - ss(t1 - 0.25, t1, t))
    if l1:
        f = over(f, fit(mk(l1, (250, 250, 250), size), 540, y), 540, y + (1 - a) * 16, a)
    if l2:
        u = cl((t - t0 - 0.18) / 0.3)
        f = over(f, fit(mk(l2, c2, size), 540, y + size * 1.15), 540, y + size * 1.15, a * ease(u), scale=1 + 0.25 * (1 - eob(u)))
    return f


def _stroke_text(txt, size, col, stroke=6):
    fnt = font('inter', size, 'ExtraBold')
    bb = fnt.getbbox(txt, stroke_width=stroke)
    im = Image.new('RGBA', (bb[2] - bb[0] + 60, bb[3] - bb[1] + 60), (0, 0, 0, 0))
    sh = Image.new('RGBA', im.size, (0, 0, 0, 0))
    ImageDraw.Draw(sh).text((30 - bb[0] + 4, 30 - bb[1] + 6), txt, font=fnt, fill=(0, 0, 0, 160), stroke_width=stroke, stroke_fill=(0, 0, 0, 160))
    sh = sh.filter(ImageFilter.GaussianBlur(6))
    im.alpha_composite(sh)
    ImageDraw.Draw(im).text((30 - bb[0], 30 - bb[1]), txt, font=fnt, fill=col + (255,), stroke_width=stroke, stroke_fill=(14, 14, 16, 255))
    return im


def bubble(f, txt, x, y, t, t0, t1, size=40, tail=-1):
    if t < t0 or t > t1:
        return f
    def mk():
        fnt = font('inter', size, 'ExtraBold')
        tw = fnt.getlength(txt)
        w_, h_ = int(tw + 56), int(size * 1.9)
        im = Image.new('RGBA', (w_ + 20, h_ + 40), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([4, 4, w_, h_], int(h_ * 0.45), fill=(250, 250, 248, 255), outline=(18, 18, 20, 255), width=5)
        tx = w_ * (0.25 if tail < 0 else 0.75)
        d.polygon([(tx - 14, h_ - 3), (tx + 14, h_ - 3), (tx + tail * -18, h_ + 32)], fill=(250, 250, 248, 255), outline=(18, 18, 20, 255))
        d.line([(tx - 14, h_ - 1), (tx + 14, h_ - 1)], fill=(250, 250, 248, 255), width=7)
        d.text((32, (h_ - size) / 2 - size * 0.12), txt, font=fnt, fill=(18, 18, 20, 255))
        return im
    im = cache(('bub', txt, size, tail), mk)
    u = (t - t0) / 0.25
    a = min(1, u) * (1 - ss(t1 - 0.2, t1, t))
    return over(f, im, x, y, a, scale=0.6 + 0.4 * eob(u))


HOTW = {'azovstal', 'зомбі', 'відпустці', 'чай', 'вижившого', 'сповіщення', 'бета-тест', '25', 'грудня', 'закінчується'}


def _n(w):
    return w.strip(',.!?—:«»').lower()


def captions(f, t):
    if not WORDS:
        return f
    groups = [(0, 5), (5, 8), (8, 10), (10, 16), (16, 20), (20, 21), (21, 23), (23, 24)]
    gs = []
    i = 0
    breaks = {'сервер,', 'відпустці.', 'Багаття,', 'чай', 'горизонті.', 'сповіщення.', 'Бета-тест.', 'грудня.', 'закінчується.'}
    cur = []
    for a, b, w in WORDS:
        cur.append((a, b, w))
        if w in breaks:
            gs.append(cur); cur = []
    for k_, g in enumerate(gs):
        a0 = g[0][0] - 0.05
        a1 = min(g[-1][1] + 0.45, gs[k_ + 1][0][0] - 0.05 if k_ + 1 < len(gs) else 99)
        if not (a0 <= t < a1):
            continue
        x = 0
        ims = []
        for a, b, w in g:
            col = AMB if _n(w) in HOTW else (250, 250, 250)
            ims.append(cache(('cw22', w, col), lambda w=w, col=col: _stroke_text(w, 50, col, 5)))
        gap = -40
        tot = sum(im.width for im in ims) + gap * (len(ims) - 1)
        sc = min(1.0, 760 / max(1, tot - 60))
        xx = 480 - tot * sc / 2
        for (a, b, w), im in zip(g, ims):
            ww = im.width * sc
            al = 1.0 if t >= a - 0.03 else 0.0
            pu = 1 + 0.1 * (1 - eo(cl((t - a) / 0.15))) if t >= a else 1
            if al > 0:
                f = over(f, im, xx + ww / 2, 1400, 1.0, scale=sc * pu)
            xx += ww + gap * sc
    return f


# ------------------------------------------------------------------ zombie looks
LA = dict(scarf=(150, 46, 46))
LB = dict(coat=(70, 76, 88), skin=(120, 146, 120), pants=(70, 60, 50))
LC = dict(coat=(96, 80, 60), skin=(136, 150, 112), pants=(48, 54, 64))
MUGA, MUGB = (214, 210, 196), (80, 120, 168)


# ================================================================== shots
def sh_village(u, D, t):
    im = world().copy()
    d = ImageDraw.Draw(im)
    # tiny camp in the distance with glowing fire
    fire(d, 760, 1330, 0.32, t)
    zrig.S = SSx
    zrig.zombie(d, 700, 1310, 0.34, dict(mug=MUGA, ua_f=50, fa_f=-100), LA, warm=0.5)
    zrig.zombie(d, 830, 1310, 0.34, dict(flip=True, mug=MUGB, ua_f=40, fa_f=-110), LB, warm=0.5)
    z = 1.0 + 0.05 * (u / D)
    f = cam(im, 540, 960 + 40 * (1 - u / D), z)
    f = warm_glow(f, 540 + (760 - 540) * z, 960 + (1330 - 960) * z, 90, 0.35)
    f = snowfall(f, t, 150, 0.8)
    f = title(f, 'ПОКИ РОЗРОБНИКИ AZOVSTAL', 'ГОТУЮТЬ СЕРВЕР…', t, 0.25, SH[1][1] + 0.05, 600, AMB, 66)
    return f


def camp_scene(t, react=0.0, jump=0.0, run=0.0, sip_a=0.0, sip_b=0.0, chat=0.0, hat_c=None):
    """medium shot of the camp (2x canvas). react 0..1 shock; jump 0..1; run 0..1 flight."""
    im = world(860).copy()
    d = ImageDraw.Draw(im)
    zrig.S = SSx
    FX, FY = 540, 1330
    log_seat(d, 300, 1300, 230, 1.2)
    log_seat(d, 780, 1300, 230, 1.2)
    # zombie A (left, faces right)
    def pose_sit(flip, sip, chat_ph, mug):
        p = dict(flip=flip, mug=mug, eyes=0.55, jaw=0.15 + 0.5 * max(0, math.sin(chat_ph)) * (chat_ph > 0),
                 ua_f=60 - 70 * sip, fa_f=-100 - 60 * sip, mug_tilt=-40 * sip, bob=2 * math.sin(t * 2 + flip))
        return p
    for who, (x0, flip, look, mug, sip) in enumerate(((320, False, LA, MUGA, sip_a), (760, True, LB, MUGB, sip_b))):
        ph = t * 7 + who * 3 if (chat > 0 and (int(t * 0.8) % 2 == who)) else -1
        p = pose_sit(flip, sip, ph, mug)
        hy = 1255
        hx = x0
        if react > 0:
            p.update(eyes=1.0 + react, brow=react, jaw=react, mug_tilt=0, ua_f=60 - 120 * react, fa_f=-90 - 30 * react)
        if jump > 0:
            j = jump
            hy -= 150 * math.sin(math.pi * min(1, j * 1.2)) + 40 * min(1, j)
            p.update(th_b=60 + 30 * j, sh_b=95, th_f=70 + 20 * j, sh_f=100, mug=None)
        if run > 0:
            dirn = -1 if who == 0 else 1
            hx = x0 + dirn * (run ** 1.6) * 900
            hy = 1215 - 14 * abs(math.sin(t * 22))
            phs = math.sin(t * 22 + who)
            p.update(flip=(dirn < 0), lean=28, th_b=90 + 55 * phs, sh_b=130 + 40 * phs, th_f=90 - 55 * phs, sh_f=130 - 40 * phs,
                     ua_f=-60 + 80 * phs, fa_f=-100, ua_b=140 - 80 * phs, fa_b=60, mug=None, eyes=2.0, brow=1, jaw=1)
        zrig.zombie(d, hx, hy, 1.2, p, look, warm=0.55 * (1 - min(1, run * 2)))
    fire(d, FX, FY, 1.0, t)
    sparks(d, FX, FY, 1.0, t)
    return im


def sh_camp(u, D, t):
    sip_a = ss(0.6, 1.0, u) * (1 - ss(1.6, 2.0, u))
    im = camp_scene(t, sip_a=sip_a, chat=1)
    d = ImageDraw.Draw(im)
    steam(d, 400, 1060, 1.2, t); steam(d, 690, 1060, 1.2, t + 0.5)
    f = cam(im, 540, 1150, 1.25 + 0.05 * u / D)
    f = warm_glow(f, 540, 1330 - 0 + (1330 - 1150) * 0.25, 340, 0.22 + 0.03 * math.sin(t * 13))
    f = snowfall(f, t, 120, 0.7)
    if VAR == 'A':
        f = bubble(f, 'Гррр… кайф', 330, 700, t, SH[1][1] + 0.5, SH[1][1] + 2.2, 38, -1)
        f = title(f, 'ЗОМБІ', 'У ВІДПУСТЦІ', t, SH[1][1] + 0.15, SH[2][1] + 0.05, 330, AMB, 80)
    return f


def sh_sip(u, D, t):
    im = world(860).copy()
    # blur the background for depth
    im = im.filter(ImageFilter.GaussianBlur(10))
    d = ImageDraw.Draw(im)
    r = 250
    cx, cy = 540, 980 + 10 * math.sin(t * 1.6)
    sip = ss(0.2, 0.7, u) * (1 - ss(D - 0.6, D - 0.2, u))
    face_front(d, cx, cy, r, t, eyes=0.0, jaw=0.15, warm=0.6, brow=0.2 * sip)
    # mug in two hands
    mx, my = cx + 10, cy + r * 0.95 - sip * 150
    d.rounded_rectangle([PP(mx - 120, my - 140), PP(mx + 120, my + 150)], 50, fill=MUGA + (255,), outline=(18, 20, 24, 255), width=9)
    d.ellipse([PP(mx + 90, my - 80), PP(mx + 200, my + 60)], outline=(18, 20, 24, 255), width=26)
    d.ellipse([PP(mx + 96, my - 74), PP(mx + 194, my + 54)], outline=MUGA + (255,), width=14)
    d.rounded_rectangle([PP(mx - 112, my - 138), PP(mx + 112, my - 112)], 20, fill=(122, 66, 28, 255))
    d.text(PP(mx - 70, my - 40), 'Z', font=font('inter', 180, 'ExtraBold'), fill=(150, 46, 46, 255))
    for sxh in (-1, 1):
        d.ellipse([PP(mx + sxh * 120 - 60, my + 20), PP(mx + sxh * 120 + 60, my + 120)], fill=zrig._lit((128, 150, 116), 0.6) + (255,), outline=(18, 20, 24, 255), width=8)
    steam(d, mx, my - 150, 2.6, t, 4)
    f = cam(im, 540, 960, 1.0 + 0.06 * u / D)
    f = warm_glow(f, 540, 1700, 600, 0.25 + 0.04 * math.sin(t * 11))
    f = snowfall(f, t, 70, 0.6, big=1.6)
    if VAR == 'A':
        f = bubble(f, 'Ааах…', 300, 560, t, SH[2][1] + 0.9, SH[3][1], 46, 1)
    return f


def sh_horizon(u, D, t):
    im = world(1100).copy()
    d = ImageDraw.Draw(im)
    fire(d, 150, 1500, 0.3, t)
    zrig.zombie(d, 110, 1480, 0.3, dict(mug=MUGA), LA, warm=0.5)
    zrig.zombie(d, 200, 1480, 0.3, dict(flip=True, mug=MUGB), LB, warm=0.5)
    f = cam(im, 400 + 280 * ease(u / D), 1100, 1.35)
    f = snowfall(f, t, 160, 0.8, wind=60)
    return f


def sh_phone(u, D, t):
    im = Image.new('RGBA', (CW, CHh), (0, 0, 0, 255))
    g = _grad(CHh, (176, 194, 224), (232, 238, 248))
    im = Image.fromarray(np.broadcast_to(g, (CHh, CW, 3)).astype(np.uint8)).convert('RGBA')
    d = ImageDraw.Draw(im)
    r = _random.Random(2)
    for _ in range(40):
        x, y = r.uniform(0, W), r.uniform(0, H)
        ww = r.uniform(80, 260)
        d.ellipse([PP(x - ww, y - ww * 0.3), PP(x + ww, y + ww * 0.3)], fill=(244, 248, 255, 120))
        d.ellipse([PP(x - ww * 0.7, y + ww * 0.2), PP(x + ww * 0.7, y + ww * 0.34)], fill=(150, 170, 206, 60))
    ring = SHT['phone'] + (T_RING - SHT['phone'])
    lit = ease(cl((t - ring) / 0.2))
    buzz = 9 * math.sin(t * 90) * (1 if 0 < t - ring < 1.6 and int((t - ring) * 3) % 2 == 0 else 0)
    ph = phone_img(300, lit, t).rotate(-24 + buzz * 0.3, Image.BICUBIC, expand=True)
    pr = ph.resize((ph.width * SSx, ph.height * SSx), Image.LANCZOS)
    im.alpha_composite(pr, (int((540 + buzz) * SSx - pr.width / 2), int(980 * SSx - pr.height / 2)))
    # snow half-burying the phone edge
    d = ImageDraw.Draw(im)
    d.ellipse([PP(300, 1220), PP(820, 1330)], fill=(240, 244, 252, 255))
    d.ellipse([PP(560, 680), PP(760, 740)], fill=(240, 244, 252, 230))
    f = cam(im, 540, 960, 1.0 + 0.08 * u / D)
    if lit > 0:
        f = glow_disc(f, 540, 960, 380, np.array([0.45, 0.6, 1.0], np.float32), 0.25 * lit)
        for k_ in range(3):
            pu = ((t - ring) * 0.9 + k_ / 3) % 1.0
            if t - ring > 0:
                rr = 200 + 420 * pu
                ov = Image.new('RGBA', (W, H), (0, 0, 0, 0))
                ImageDraw.Draw(ov).ellipse([540 - rr, 960 - rr * 0.6, 540 + rr, 960 + rr * 0.6], outline=(150, 190, 255, int(180 * (1 - pu))), width=5)
                a = np.asarray(ov, np.float32) / 255
                f = f * (1 - a[..., 3:]) + a[..., :3] * a[..., 3:]
    f = snowfall(f, t, 60, 0.7, big=1.4)
    if VAR == 'A':
        f = bubble(f, 'дзинь!', 760, 600, t, ring, ring + 1.4, 44, 1)
    return f


def sh_walk(u, D, t):
    im = camp_scene(t, chat=0)
    d = ImageDraw.Draw(im)
    # phone glowing on the snow in the foreground
    pxp, pyp = 610, 1530
    d.rounded_rectangle([PP(pxp - 40, pyp - 14), PP(pxp + 40, pyp + 14)], 10, fill=(120, 170, 255, 255), outline=(18, 20, 24, 255), width=4)
    k = ease(cl(u / (D * 0.7)))
    hx = 1180 - (1180 - 720) * k
    phs = math.sin(u * 7)
    bend = ss(D * 0.7, D * 0.95, u)
    p = dict(flip=True, hat=True, eyes=0.7, th_b=90 + 22 * phs * (1 - bend), sh_b=92 + 10 * phs, th_f=90 - 22 * phs * (1 - bend), sh_f=92 - 10 * phs,
             ua_f=110 - 30 * phs, fa_f=100, ua_b=80 + 30 * phs, fa_b=110, lean=-6 + 40 * bend, bob=-6 * abs(phs) * (1 - bend))
    if bend > 0:
        p.update(ua_f=120 + 20 * bend, fa_f=110, th_f=70, sh_f=100, th_b=100, sh_b=95)
    zrig.zombie(d, hx, 1400 + 30 * bend, 1.25, p, LC, warm=0.25)
    f = cam(im, 620, 1180, 1.25)
    f = warm_glow(f, 540 + (540 - 620) * 0.25, 1180 + (1330 - 1180) * 1.25, 300, 0.2)
    f = glow_disc(f, 540 + (pxp - 620) * 1.25, 960 + (pyp - 1180) * 1.25, 90, np.array([0.5, 0.65, 1.0], np.float32), 0.35)
    f = snowfall(f, t, 120, 0.7)
    return f


def sh_hand(u, D, t):
    g = _grad(CHh, (176, 194, 224), (232, 238, 248))
    im = Image.fromarray(np.broadcast_to(g, (CHh, CW, 3)).astype(np.uint8)).convert('RGBA')
    d = ImageDraw.Draw(im)
    grab = ss(D * 0.45, D * 0.6, u)
    lift = ss(D * 0.62, D * 0.98, u)
    ph = phone_img(300, 1.0, t).rotate(-24 * (1 - grab), Image.BICUBIC, expand=True)
    py = 1180 - lift * 1400
    pr = ph.resize((ph.width * SSx, ph.height * SSx), Image.LANCZOS)
    im.alpha_composite(pr, (int(540 * SSx - pr.width / 2), int(py * SSx - pr.height / 2)))
    if lift < 0.05:
        d.ellipse([PP(300, 1440), PP(820, 1540)], fill=(240, 244, 252, 255))
    reach = ease(cl(u / (D * 0.5)))
    wy = -200 + (1060 - -200) * reach - lift * 1400
    zombie_hand(d, 560, wy, 1.0, warm=0.15, open_=1 - grab, ang=100)
    f = cam(im, 540, 960, 1.04)
    f = glow_disc(f, 540, py, 300, np.array([0.45, 0.6, 1.0], np.float32), 0.2)
    f = snowfall(f, t, 60, 0.7, big=1.5)
    return f


def sh_screen(u, D, t):
    im = world(860).copy().filter(ImageFilter.GaussianBlur(14))
    n = ss(0.15, 0.55, u)
    ph = phone_img(560, 1.0, t, notif=n, big=True)
    pr = ph.resize((ph.width * SSx, ph.height * SSx), Image.LANCZOS)
    y = 900 + 6 * math.sin(t * 3)
    im.alpha_composite(pr, (int(540 * SSx - pr.width / 2), int(y * SSx - pr.height / 2)))
    d = ImageDraw.Draw(im)
    # zombie hands gripping the phone's sides
    for sxh in (-1, 1):
        zombie_hand(d, 540 + sxh * 285, y + 330, 0.95, warm=0.2, open_=0.15, ang=-90 - sxh * 35)
    f = cam(im, 540, 960, 1.0 + 0.05 * u / D)
    f = glow_disc(f, 540, 900, 500, np.array([0.45, 0.6, 1.0], np.float32), 0.12)
    # date pulse
    if VAR == 'A':
        f = title(f, None, '25.12.2026', t, SHT['screen'] + 1.0, SHT['eye'] + 0.05, 1440 - 92, REDC, 84)
    return f


def sh_eye(u, D, t):
    k = ease(cl(u / 0.25))
    skin = (128, 150, 116)
    im = Image.new('RGBA', (CW, CHh), skin + (255,))
    d = ImageDraw.Draw(im)
    O = (18, 20, 24, 255)
    # skin texture spots
    r = _random.Random(5)
    for _ in range(40):
        x, y = r.uniform(0, W), r.uniform(0, H)
        rr = r.uniform(10, 40)
        d.ellipse([PP(x - rr, y - rr), PP(x + rr, y + rr)], fill=(112, 134, 102, 255))
    cx, cy = 540, 960
    ew, eh = 400, 150 + 110 * k
    d.ellipse([PP(cx - ew - 40, cy - eh - 40), PP(cx + ew + 40, cy + eh + 40)], fill=(70, 84, 64, 255))
    d.ellipse([PP(cx - ew, cy - eh), PP(cx + ew, cy + eh)], fill=(236, 232, 200, 255), outline=O, width=14)
    for i in range(7):  # veins
        a = math.radians(i * 52 + 10)
        x0, y0 = cx + math.cos(a) * ew * 0.95, cy + math.sin(a) * eh * 0.95
        x1, y1 = cx + math.cos(a) * ew * 0.55, cy + math.sin(a) * eh * 0.55
        d.line([PP(x0, y0), PP((x0 + x1) / 2 + 10, (y0 + y1) / 2 - 8), PP(x1, y1)], fill=(200, 80, 70, 255), width=5)
    ir = 170
    d.ellipse([PP(cx - ir, cy - ir), PP(cx + ir, cy + ir)], fill=(176, 190, 120, 255), outline=O, width=10)
    pr = 90 - 62 * k
    d.ellipse([PP(cx - pr, cy - pr), PP(cx + pr, cy + pr)], fill=(16, 16, 16, 255))
    d.ellipse([PP(cx + 50, cy - 80), PP(cx + 90, cy - 40)], fill=(255, 255, 255, 230))
    # lids
    d.rectangle([PP(0, 0), PP(W, cy - eh - 20)], fill=skin + (255,))
    d.rectangle([PP(0, cy + eh + 20), PP(W, H)], fill=skin + (255,))
    d.ellipse([PP(cx - ew - 40, cy - eh - 40), PP(cx + ew + 40, cy + eh + 40)], outline=(70, 84, 64, 255), width=24)
    by = cy - eh - 170 - 120 * k
    d.line([PP(cx - 430, by + 40), PP(cx - 100, by - 30), PP(cx + 380, by + 10)], fill=(40, 36, 32, 255), width=70)
    f = cam(im, 540, 960, 1.0 + 0.1 * k)
    f = shake(f, 14 * k * (1 - cl((u - 0.3) / 0.5)), t)
    return f


def shake(f, amp, t):
    if amp < 0.5:
        return f
    return np.roll(np.roll(f, int(amp * math.sin(t * 91)), axis=1), int(amp * 0.7 * math.cos(t * 77)), axis=0)


MUG_FLY = None


def sh_panic(u, D, t):
    jump = ss(0.0, 0.5, u)
    run = cl((u - 0.7) / (D - 0.9))
    im = camp_scene(t, react=1.0, jump=jump if run <= 0 else 0, run=run)
    d = ImageDraw.Draw(im)
    # santa zombie runs off right holding phone
    cx_ = 860 + (run ** 1.5) * 900
    phs = math.sin(t * 22)
    zrig.zombie(d, cx_, 1330 - 12 * abs(phs) - 120 * math.sin(math.pi * min(1, u / 0.5)) * (run <= 0), 1.15,
                dict(flip=False, hat=True, eyes=2, brow=1, jaw=1, lean=24 * (run > 0), phone=(120, 170, 255),
                     th_b=90 + 50 * phs * (run > 0), sh_b=120, th_f=90 - 50 * phs * (run > 0), sh_f=120, ua_f=-70, fa_f=-120), LC, warm=0.3)
    # flying mugs with tea splash
    for k_, (x0, vx, col) in enumerate(((380, -260, MUGA), (700, 300, MUGB))):
        tt = u
        x = x0 + vx * tt
        y = 1150 - 900 * tt + 900 * tt * tt
        if y < 1900:
            ang = 360 * tt * (1 if vx > 0 else -1)
            mug = Image.new('RGBA', (120, 120), (0, 0, 0, 0)); md = ImageDraw.Draw(mug)
            md.rounded_rectangle([30, 26, 90, 100], 12, fill=col + (255,), outline=(18, 20, 24, 255), width=5)
            md.ellipse([82, 44, 112, 84], outline=(18, 20, 24, 255), width=8)
            mug = mug.rotate(ang, Image.BICUBIC).resize((240, 240), Image.LANCZOS)
            im.alpha_composite(mug, (int(x * SSx - 120), int(y * SSx - 120)))
            for j in range(6):
                dx = x - vx * 0.08 * j + math.sin(j * 3) * 20
                dy = y + 30 * j
                d.ellipse([PP(dx - 9, dy - 9), PP(dx + 9, dy + 9)], fill=(150, 86, 40, 220))
    f = cam(im, 540, 1150, 1.2)
    f = warm_glow(f, 540, 1330 + (1330 - 1150) * 0.2, 300, 0.2)
    f = shake(f, 10 * (1 - cl(u / 0.6)), t)
    # !!! marks
    for k_, (x, y) in enumerate(((290, 620), (790, 620))):
        f = over(f, cache(('excl',), lambda: _stroke_text('!!!', 120, REDC, 7)), x - (run ** 1.6) * 900 * (1 if k_ == 0 else -1) * 1.2, y,
                 ease(cl(u / 0.15)), scale=0.7 + 0.3 * eob(cl(u / 0.25)))
    # speed lines while running
    if run > 0:
        ov = Image.new('RGBA', (W, H), (0, 0, 0, 0)); od = ImageDraw.Draw(ov)
        rr = _random.Random(int(t * 30))
        for _ in range(18):
            y = rr.uniform(500, 1500); x = rr.uniform(0, W); l = rr.uniform(80, 220)
            od.line([x, y, x + l, y], fill=(255, 255, 255, 120), width=4)
        a = np.asarray(ov, np.float32) / 255
        f = f * (1 - a[..., 3:]) + a[..., :3] * a[..., 3:]
    f = snowfall(f, t, 120, 0.7)
    return f


def sh_final(u, D, t):
    im = world(1000).copy().filter(ImageFilter.GaussianBlur(16))
    f = cam(im, 540, 960, 1.05)
    f = f * 0.55 + np.array([0.04, 0.05, 0.08], np.float32) * 0.45
    tl = SHT['final']
    al = ease(cl((t - tl - 0.1) / 0.7))
    f = glow_disc(f, 540, 560, 260, np.array([0.9, 0.3, 0.25], np.float32), 0.08 * al)
    f = over(f, logo_frame(230, cl((t - tl - 0.5) / 1.2) if t - tl < 1.7 else None), 540, 560 + (1 - al) * 16, al, blur=(1 - al) * 8, shadow=0.6)
    f = title(f, 'ВІДПУСТКА', 'ЗАКІНЧУЄТЬСЯ', t, tl + 0.35, DUR + 1, 780, AMB, 92)
    # date badge
    def badge():
        tx = _stroke_text('25.12.2026', 110, (250, 250, 250), 7)
        lb = _stroke_text('БЕТА-ТЕСТ', 40, REDC, 5)
        can = Image.new('RGBA', (max(tx.width, lb.width) + 20, tx.height + lb.height - 30), (0, 0, 0, 0))
        can.alpha_composite(lb, ((can.width - lb.width) // 2, 0))
        can.alpha_composite(tx, ((can.width - tx.width) // 2, lb.height - 40))
        return can
    u2 = cl((t - tl - 1.0) / 0.35)
    if u2 > 0:
        f = over(f, fit(cache('badge22', badge), 540, 1080), 540, 1080, ease(u2), scale=0.6 + 0.4 * eob(u2))
    u3 = cl((t - tl - 1.6) / 0.4)
    if u3 > 0:
        row = cache('dcrow22', lambda: _dcrow())
        f = over(f, row, 540, 1240, ease(u3))
    f = snowfall(f, t, 140, 0.7)
    return f


def _dcrow():
    b = dc_badge(46)
    tx = text_img('discord.gg/c4py8Cm7e', 'inter', 34, 'SemiBold', 2, (230, 234, 240), pad=14)
    can = Image.new('RGBA', (b.width + tx.width + 6, max(b.height, tx.height)), (0, 0, 0, 0))
    can.alpha_composite(b, (0, (can.height - b.height) // 2))
    can.alpha_composite(tx, (b.width - 10, (can.height - tx.height) // 2))
    return can


FN = dict(village=sh_village, camp=sh_camp, sip=sh_sip, horizon=sh_horizon, phone=sh_phone, walk=sh_walk, hand=sh_hand,
          screen=sh_screen, eye=sh_eye, panic=sh_panic, final=sh_final)


def frame(i):
    t = i / FPS
    n, u, D = shot_at(t)
    f = FN[n](u, D, t)
    # quick flash-cut feel at shot starts (2 frames brighten)
    if 0 < t and u < 2 / FPS and n in ('eye', 'panic'):
        f = f * 0.6 + 0.4
    f = vignette(f)
    if n not in ('village', 'final'):
        f = captions(f, t)
    if t < 0.3:
        f = f * ease(t / 0.3)
    if t > DUR - 0.5:
        f = f * (1 - ss(DUR - 0.5, DUR, t))
    return (np.clip(f, 0, 1) * 255 + 0.5).astype(np.uint8)


ACCENTS[:] = [(s[1], 'cut') for s in SH[1:]]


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
        nch = nw * 3
        bounds = [(k, NF * k // nch, NF * (k + 1) // nch) for k in range(nch)]
        with Pool(nw) as pool:
            outs = pool.map(worker, bounds, chunksize=1)
        with open(f"{OUT}/list.txt", 'w') as fh:
            for o in outs:
                fh.write(f"file '{o}'\n")
        print('done', NF)
