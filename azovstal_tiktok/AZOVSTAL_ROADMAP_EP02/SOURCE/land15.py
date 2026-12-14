"""Stylised atmospheric post-apocalyptic landscape (graphic backdrop, NOT game footage).
Layers: sky + clouds, far ridge, industrial silhouettes (steelworks), mid treeline, near forest, drifting fog."""
import numpy as np, math
from PIL import Image, ImageDraw, ImageFilter
W, H = 1080, 1920
PADX = 360           # extra width for camera pans
LW = W + PADX


def _noise(w, h, scale, octaves=4, seed=0):
    r = np.random.default_rng(seed)
    out = np.zeros((h, w), np.float32); amp = 1.0; tot = 0
    for o in range(octaves):
        s = max(2, int(scale / 2 ** o))
        g = r.standard_normal((h // s + 3, w // s + 3)).astype(np.float32)
        im = Image.fromarray(g).resize(((w // s + 3) * s, (h // s + 3) * s), Image.BICUBIC)
        out += np.asarray(im, np.float32)[:h, :w] * amp; tot += amp; amp *= 0.5
    out /= tot
    return (out - out.min()) / (out.max() - out.min() + 1e-6)


def _ridge(r, n, base, amp, rough):
    x = np.linspace(0, 1, n)
    y = np.full(n, base, np.float32)
    for k in range(1, 7):
        y += amp / k ** rough * np.sin(2 * math.pi * (k * x * r.uniform(0.6, 1.4) + r.uniform(0, 1)))
    return y


def _mask(draw_fn, ss=2):
    im = Image.new('L', (LW * ss, H * ss), 0)
    draw_fn(ImageDraw.Draw(im), ss)
    return np.asarray(im.resize((LW, H), Image.LANCZOS), np.float32) / 255


def _trees(d, ss, r, base_y, hmin, hmax, dens, jitter=12, xs=None):
    x = 0
    while x < LW:
        h = r.uniform(hmin, hmax); w = h * r.uniform(0.17, 0.26)
        by = base_y(x) + r.uniform(-jitter, jitter) * 0.3
        top = by - h
        n = int(9 + h / 18)
        L, R = [], []
        for k in range(n + 1):
            u = k / n                      # 0 top -> 1 bottom
            yk = top + u * h * 0.92
            wk = w * (0.08 + 0.92 * u ** 0.9)
            out = 1.0 if k % 2 else r.uniform(0.45, 0.7)  # jagged branch tips
            L.append(((x - wk * out * r.uniform(0.85, 1.15)) * ss, (yk + (r.uniform(2, 7) if k % 2 else 0)) * ss))
            R.append(((x + wk * out * r.uniform(0.85, 1.15)) * ss, (yk + (r.uniform(2, 7) if k % 2 else 0)) * ss))
        d.polygon([(x * ss, (top - h * 0.05) * ss)] + R + [((x + 3) * ss, (by + 50) * ss), ((x - 3) * ss, (by + 50) * ss)] + L[::-1], fill=255)
        x += r.uniform(0.35, 1.0) * w / dens


def _industry(d, ss, r, base, scale=1.0):
    x = 40
    while x < LW - 40:
        kind = r.choice(['hall', 'stack', 'furnace', 'crane', 'tank', 'gap'], p=[0.26, 0.24, 0.16, 0.1, 0.12, 0.12])
        s = scale
        if kind == 'hall':
            w = r.uniform(90, 220) * s; h = r.uniform(40, 90) * s
            d.rectangle([x * ss, (base - h) * ss, (x + w) * ss, (base + 60) * ss], fill=255)
            if r.uniform() < 0.6:  # saw-tooth roof
                n = int(w // (26 * s)) or 1
                for k in range(n):
                    x0 = x + k * w / n
                    d.polygon([(x0 * ss, (base - h) * ss), ((x0 + w / n) * ss, (base - h) * ss), ((x0 + w / n) * ss, (base - h - 16 * s) * ss)], fill=255)
            x += w + r.uniform(4, 30) * s
        elif kind == 'stack':
            h = r.uniform(180, 380) * s; w0 = r.uniform(10, 18) * s
            d.polygon([((x - w0) * ss, (base + 60) * ss), ((x + w0) * ss, (base + 60) * ss), ((x + w0 * 0.65) * ss, (base - h) * ss), ((x - w0 * 0.65) * ss, (base - h) * ss)], fill=255)
            for k in range(2):
                yy = base - h * (0.55 + 0.3 * k)
                d.rectangle([(x - w0 * 0.9) * ss, yy * ss, (x + w0 * 0.9) * ss, (yy + 4 * s) * ss], fill=255)
            STACKS.append((x, base - h))
            x += r.uniform(30, 80) * s
        elif kind == 'furnace':
            h = r.uniform(150, 230) * s; w0 = r.uniform(22, 34) * s
            d.rectangle([(x - w0) * ss, (base - h * 0.55) * ss, (x + w0) * ss, (base + 60) * ss], fill=255)
            d.polygon([((x - w0) * ss, (base - h * 0.55) * ss), ((x + w0) * ss, (base - h * 0.55) * ss), ((x + w0 * 0.4) * ss, (base - h) * ss), ((x - w0 * 0.4) * ss, (base - h) * ss)], fill=255)
            d.line([((x + w0 * 0.3) * ss, (base - h) * ss), ((x + w0 * 2.6) * ss, (base - h * 0.35) * ss)], fill=255, width=int(7 * s * ss))
            d.line([((x - w0 * 0.3) * ss, (base - h) * ss), ((x - w0 * 2.2) * ss, (base - h * 0.42) * ss)], fill=255, width=int(5 * s * ss))
            for k in range(3):
                cx = x + (k - 1) * w0 * 2.2 + w0 * 4
                d.rectangle([(cx - 9 * s) * ss, (base - h * 0.42) * ss, (cx + 9 * s) * ss, (base + 60) * ss], fill=255)
            x += w0 * 7 + r.uniform(10, 40) * s
        elif kind == 'crane':
            h = r.uniform(140, 220) * s
            d.line([(x * ss, (base + 60) * ss), (x * ss, (base - h) * ss)], fill=255, width=int(5 * s * ss))
            L = r.uniform(80, 160) * s; dirn = r.choice([-1, 1])
            d.line([((x - dirn * 30 * s) * ss, (base - h) * ss), ((x + dirn * L) * ss, (base - h) * ss)], fill=255, width=int(4 * s * ss))
            d.line([((x + dirn * L * 0.8) * ss, (base - h) * ss), ((x + dirn * L * 0.8) * ss, (base - h * 0.6) * ss)], fill=255, width=max(1, int(1.5 * s * ss)))
            for k in range(int(h // (14 * s))):
                yy = base - k * 14 * s
                d.line([((x - 5 * s) * ss, yy * ss), ((x + 5 * s) * ss, (yy - 14 * s) * ss)], fill=255, width=max(1, int(1.5 * s * ss)))
            x += r.uniform(40, 90) * s
        elif kind == 'tank':
            rr = r.uniform(24, 50) * s
            d.rectangle([(x - rr) * ss, (base - rr * 1.3) * ss, (x + rr) * ss, (base + 60) * ss], fill=255)
            d.ellipse([(x - rr) * ss, (base - rr * 1.3 - rr * 0.35) * ss, (x + rr) * ss, (base - rr * 1.3 + rr * 0.35) * ss], fill=255)
            x += rr * 2 + r.uniform(6, 30) * s
        else:
            x += r.uniform(40, 140) * s


STACKS = []
SHOTS = {}


def build(name, seed, hz=1080, industry=True, ind_scale=1.0, near_y=1330, tint=(0.80, 0.86, 0.93), sun=(680, 900), near_dark=0.07):
    global STACKS
    STACKS = []
    r = np.random.default_rng(seed)
    yy = np.arange(H, dtype=np.float32)[:, None]
    # sky: dark zenith -> cold haze at horizon
    k = np.clip((yy - 150) / (hz - 150), 0, 1) ** 1.6
    sky = np.array([0.05, 0.055, 0.065], np.float32) * (1 - k[..., None]) + np.array(tint, np.float32) * 0.42 * k[..., None]
    sky = np.broadcast_to(sky, (H, LW, 3)).copy()
    xx = np.arange(LW, dtype=np.float32)[None, :]
    g = np.exp(-(((xx - sun[0] - PADX / 2) / 420) ** 2 + ((yy - sun[1]) / 300) ** 2))
    sky += g[..., None] * np.array([0.30, 0.31, 0.32], np.float32)
    cl = _noise(LW, H, 260, 5, seed + 1)
    cl = np.clip((cl - 0.45) * 2.2, 0, 1) * np.clip(1 - np.abs(yy - hz * 0.62) / (hz * 0.55), 0, 1)
    sky = sky * (1 - 0.35 * cl[..., None]) + 0.08 * cl[..., None] * np.array(tint, np.float32)
    haze = np.array(tint, np.float32) * 0.40
    lay = []
    # far ridge
    rid = _ridge(r, LW, hz - 10, 26, 1.2)
    m = (yy > rid[None, :]).astype(np.float32)
    lay.append((m, haze * 0.86, 0.12))
    if industry:
        mi = _mask(lambda d, ss: _industry(d, ss, r, hz + 18, ind_scale))
        lay.append((mi, haze * 0.62, 0.22))
    rid2 = _ridge(r, LW, hz + 60, 20, 1.5)
    mt = _mask(lambda d, ss: (_trees(d, ss, r, lambda x: rid2[int(min(LW - 1, x))], 26, 70, 2.2), d.polygon([(0, rid2[0] * ss)] + [(x * ss, rid2[x] * ss) for x in range(0, LW, 8)] + [(LW * ss, H * ss), (0, H * ss)], fill=255)))
    lay.append((mt, haze * 0.40, 0.45))
    rid3 = _ridge(r, LW, near_y, 45, 1.3)
    mn = _mask(lambda d, ss: (_trees(d, ss, r, lambda x: rid3[int(min(LW - 1, x))], 120, 330, 1.4, 30), d.polygon([(0, rid3[0] * ss)] + [(x * ss, rid3[x] * ss) for x in range(0, LW, 8)] + [(LW * ss, H * ss), (0, H * ss)], fill=255)))
    lay.append((mn, np.array([near_dark] * 3, np.float32) * np.array(tint, np.float32), 1.0))
    fog = _noise(LW + 800, 520, 180, 5, seed + 7)
    ang = np.arctan2(yy - sun[1], xx - sun[0] - PADX / 2)
    rn = _noise(720, 4, 36, 2, seed + 9)[1]
    ray = rn[((ang + math.pi) / (2 * math.pi) * 719).astype(int)]
    dist = np.sqrt((yy - sun[1]) ** 2 + (xx - sun[0] - PADX / 2) ** 2)
    rays = (np.clip(ray - 0.5, 0, 1) * 1.4 * np.exp(-dist / 900) * (yy < hz + 40)).astype(np.float32)
    plume = _noise(260, 900, 70, 4, seed + 13)
    SHOTS[name] = dict(sky=sky.astype(np.float32), lay=lay, fog=fog, hz=hz, near_y=near_y, stacks=list(STACKS), rays=rays, plume=plume, tint=np.array(tint, np.float32))


def render(name, t, pan=0.0, rise=0.0, fog_k=1.0, smoke=True):
    """pan in [-1,1] (camera x), rise = camera vertical move in px (applied with parallax)."""
    S = SHOTS[name]
    def sl(a, par):
        x0 = int(PADX / 2 + pan * PADX / 2 * par)
        dy = int(rise * par)
        out = a[:, x0:x0 + W]
        if dy:
            out = np.roll(out, dy, 0)
            if dy > 0: out[:dy] = out[dy:dy + 1]
        return out
    f = sl(S['sky'], 0.05).copy()
    f += sl(S['rays'], 0.05)[..., None] * np.array([0.07, 0.075, 0.08], np.float32) * (0.75 + 0.25 * math.sin(t * 0.7))
    if smoke:
        for (sx, sy) in S['stacks']:
            x = int(sx - PADX / 2 - pan * PADX / 2 * 0.22) - 30; y1 = int(sy + rise * 0.22)
            pl = S['plume']; ph = pl.shape[0]
            for j in range(0, 1):
                y0 = y1 - 620
                if x < -260 or x > W or y0 >= H: continue
                yy_ = np.arange(620, dtype=np.float32)[:, None] / 620      # 0 top -> 1 stack mouth
                xx_ = np.arange(260, dtype=np.float32)[None, :]
                drift = (1 - yy_) * 150                                      # wind to the right
                cx = 30 + drift
                wd = 10 + (1 - yy_) * 90
                prof = np.exp(-((xx_ - cx) / wd) ** 2) * np.clip(yy_ * 1.6, 0, 1) * (0.2 + 0.8 * yy_)
                off = int(t * 40) % ph
                nz = np.roll(pl, -off, 0)[:620]
                a = np.clip(prof * (nz * 1.4 - 0.15), 0, 1) * 0.6
                ys, xs = max(0, y0), max(0, x)
                ye, xe = min(H, y1), min(W, x + 260)
                if ye > ys and xe > xs:
                    aa = a[ys - y0:ye - y0, xs - x:xe - x][..., None]
                    f[ys:ye, xs:xe] = f[ys:ye, xs:xe] * (1 - aa) + S['tint'] * 0.30 * aa
    fog = S['fog']; hz = S['hz']
    yy = np.arange(H, dtype=np.float32)[:, None]
    bands = [(hz + 5, 70, 0.55, 0.12), (hz + 90, 90, 0.5, 0.45), (S['near_y'] + 40, 140, 0.42, 1.0)]
    for li, (m, col, par) in enumerate(S['lay']):
        mm = sl(m, par)[..., None]
        f = f * (1 - mm) + col * mm
        # fog band in front of this layer
        if li < len(bands):
            by, bh, op, fpar = bands[li]
            y0, y1 = int(by - 2.4 * bh + rise * fpar), int(by + 2.4 * bh + rise * fpar)
            y0c, y1c = max(0, y0), min(H, y1)
            if y1c > y0c:
                ox = int((t * (18 + 30 * li) + 200 * li + pan * PADX / 2 * fpar) % 700)
                nz = fog[(np.arange(y0c, y1c) - y0) % fog.shape[0]][:, ox:ox + W]
                prof = np.exp(-((np.arange(y0c, y1c, dtype=np.float32) - (by + rise * fpar)) / bh) ** 2)[:, None]
                a = np.clip(prof * (0.35 + 0.9 * nz) * op * fog_k, 0, 0.92)[..., None]
                f[y0c:y1c] = f[y0c:y1c] * (1 - a) + S['tint'] * 0.46 * a
    return f
