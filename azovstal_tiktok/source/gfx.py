import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont
import math
from scipy.ndimage import gaussian_filter

W, H = 1080, 1920
FONT_DIR = "/tmp/claude-0/s/971302904775/scratchpad/fonts"
GRAPHITE = np.array([16, 17, 20], np.float32) / 255
STEEL = np.array([217, 221, 224], np.float32) / 255
CRIMSON = np.array([197, 30, 50], np.float32) / 255
STEEL_T = (217, 221, 224)
CRIMSON_T = (197, 30, 50)


def hexf(h):
    h = h.lstrip('#')
    return np.array([int(h[i:i + 2], 16) for i in (0, 2, 4)], np.float32) / 255


def smoothstep(a, b, x):
    x = np.clip((x - a) / (b - a), 0, 1)
    return x * x * (3 - 2 * x)


def ss(a, b, x):  # scalar
    x = min(1.0, max(0.0, (x - a) / (b - a)))
    return x * x * (3 - 2 * x)


def ease_out(x):
    x = min(1.0, max(0.0, x))
    return 1 - (1 - x) ** 3


def vnoise(w, h, scale, octaves=4, seed=0, persist=0.5):
    rng = np.random.default_rng(seed)
    out = np.zeros((h, w), np.float32)
    amp, tot = 1.0, 0.0
    for o in range(octaves):
        gw = max(2, int(w / scale * 2 ** o))
        gh = max(2, int(h / scale * 2 ** o))
        g = rng.random((gh, gw)).astype(np.float32)
        out += amp * np.asarray(Image.fromarray(g, 'F').resize((w, h), Image.BICUBIC))
        tot += amp
        amp *= persist
    out /= tot
    return (out - out.min()) / (out.max() - out.min() + 1e-6)


# ---------------------------------------------------------------- fonts
_fc = {}


def font(name, size, var=None):
    key = (name, size, var)
    if key not in _fc:
        if name == 'oswald':
            f = ImageFont.truetype(f"{FONT_DIR}/Oswald.ttf", size)
            f.set_variation_by_name(var or 'Bold')
        elif name == 'inter':
            f = ImageFont.truetype(f"/usr/share/fonts/opentype/inter/Inter-{var or 'SemiBold'}.otf", size)
        elif name == 'interd':
            f = ImageFont.truetype(f"/usr/share/fonts/opentype/inter/InterDisplay-{var or 'Bold'}.otf", size)
        elif name == 'mono':
            f = ImageFont.truetype("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Medium.ttf", size) \
                if False else ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", size)
        _fc[key] = f
    return _fc[key]


def text_width(txt, f, tracking=0):
    return sum(f.getlength(c) for c in txt) + tracking * (len(txt) - 1)


def draw_tracked(draw, xy, txt, f, fill, tracking=0, anchor_center=True):
    x, y = xy
    if anchor_center:
        x = x - text_width(txt, f, tracking) / 2
    for c in txt:
        draw.text((x, y), c, font=f, fill=fill)
        x += f.getlength(c) + tracking


# ---------------------------------------------------------------- layer helpers
class Layer:
    """RGBA uint8 PIL image with parallax factor; its centre maps to frame centre at rest."""

    def __init__(self, img, p=1.0, oy=0.0):
        self.img = img
        self.p = p
        self.oy = oy  # vertical offset of layer centre relative to frame centre (layer px)


def cam_sample(layer, zoom=1.0, panx=0.0, pany=0.0, shake=(0, 0)):
    lw, lh = layer.img.size
    z = 1 + (zoom - 1) * layer.p
    cx = lw / 2 + panx * layer.p + shake[0]
    cy = lh / 2 + layer.oy + pany * layer.p + shake[1]
    a = 1 / z
    data = (a, 0, cx - (W / 2) * a, 0, a, cy - (H / 2) * a)
    return layer.img.transform((W, H), Image.Transform.AFFINE, data, resample=Image.Resampling.BILINEAR)


def compose(layers, zoom=1.0, panx=0.0, pany=0.0, shake=(0, 0)):
    base = None
    for L in layers:
        im = cam_sample(L, zoom, panx, pany, shake)
        if base is None:
            base = im
        else:
            base = Image.alpha_composite(base, im)
    return np.asarray(base.convert('RGB'), np.float32) / 255


def colorize(mask, col_top, col_bot=None, y0=None, y1=None, noise=None, noise_amt=0.0):
    """mask: float array HxW [0,1]; returns RGBA PIL. vertical gradient col_top->col_bot between y0..y1"""
    h, w = mask.shape
    if col_bot is None:
        rgb = np.broadcast_to(col_top, (h, w, 3)).copy()
    else:
        yy = np.arange(h, dtype=np.float32)[:, None]
        k = smoothstep(y0, y1, yy)[..., None]
        rgb = col_top * (1 - k) + col_bot * k
        rgb = np.broadcast_to(rgb, (h, w, 3)).copy()
    if noise is not None:
        rgb = rgb * (1 + noise_amt * (noise[..., None] - 0.5))
    out = np.dstack([np.clip(rgb, 0, 1) * 255, np.clip(mask, 0, 1) * 255]).astype(np.uint8)
    return Image.fromarray(out, 'RGBA')


def mask_canvas(w, h, ss_=2):
    im = Image.new('L', (w * ss_, h * ss_), 0)
    return im, ImageDraw.Draw(im), ss_


def mask_finish(im, w, h):
    return np.asarray(im.resize((w, h), Image.Resampling.LANCZOS), np.float32) / 255


# ---------------------------------------------------------------- sky
def sky(w, h, top, mid, hor, hor_y, seed=0, cloud_amt=0.35, cloud_dark=0.5):
    yy = np.arange(h, dtype=np.float32)[:, None, None]
    k1 = smoothstep(0, hor_y * 0.6, yy)
    k2 = smoothstep(hor_y * 0.45, hor_y, yy)
    rgb = top * (1 - k1) + mid * k1
    rgb = rgb * (1 - k2) + hor * k2
    rgb = np.broadcast_to(rgb, (h, w, 3)).copy()
    n = vnoise(w, h, 420, 6, seed)
    n2 = vnoise(w, h, 160, 4, seed + 1)
    c = np.clip((n * 0.7 + n2 * 0.3 - 0.35) * 2.0, 0, 1)
    # clouds: darker masses with lit edges toward horizon
    band = (1 - smoothstep(hor_y * 0.75, hor_y * 1.02, yy[..., 0]))
    rgb *= (1 - cloud_dark * cloud_amt * c * band)[..., None]
    rgb += (cloud_amt * 0.25 * (n2 - 0.5) * band)[..., None] * hor
    out = np.dstack([np.clip(rgb, 0, 1) * 255, np.full((h, w), 255)]).astype(np.uint8)
    return Image.fromarray(out, 'RGBA'), c * band


# ---------------------------------------------------------------- structures (draw on supersampled mask)
def d_poly(d, s, pts):
    d.polygon([(x * s, y * s) for x, y in pts], fill=255)


def d_rect(d, s, x0, y0, x1, y1, fill=255):
    d.rectangle([x0 * s, y0 * s, x1 * s, y1 * s], fill=fill)


def d_line(d, s, x0, y0, x1, y1, w):
    d.line([(x0 * s, y0 * s), (x1 * s, y1 * s)], fill=255, width=max(1, int(w * s)))


def d_ell(d, s, cx, cy, rx, ry, fill=255):
    d.ellipse([(cx - rx) * s, (cy - ry) * s, (cx + rx) * s, (cy + ry) * s], fill=fill)


def chimney(d, s, x, gy, wb, h, bands=True):
    wt = wb * 0.62
    d_poly(d, s, [(x - wb / 2, gy), (x - wt / 2, gy - h), (x + wt / 2, gy - h), (x + wb / 2, gy)])
    d_rect(d, s, x - wt / 2 - 3, gy - h - 6, x + wt / 2 + 3, gy - h + 4)
    if bands:
        for f in (0.25, 0.55):
            yy = gy - h * (1 - f)
            ww = wt + (wb - wt) * f
            d_rect(d, s, x - ww / 2 - 2, yy - 3, x + ww / 2 + 2, yy + 3)
    return (x, gy - h - 8)


def cooling_tower(d, s, x, gy, w, h):
    pts_l, pts_r = [], []
    for i in range(41):
        q = i / 40
        hw = w / 2 * (1 - 0.36 * math.sin(math.pi * min(q / 0.78, 1) * 0.5) ** 1.2 + 0.06 * max(0, q - 0.78) / 0.22)
        y = gy - q * h
        pts_l.append((x - hw, y))
        pts_r.append((x + hw, y))
    d_poly(d, s, pts_l + pts_r[::-1])


def tank(d, s, x, gy, w, h):
    d_rect(d, s, x - w / 2, gy - h, x + w / 2, gy)
    d_ell(d, s, x, gy - h, w / 2, w * 0.18)


def lattice(d, s, x0, y0, x1, y1, n, w):
    # vertical/horizontal truss between rect corners
    d_line(d, s, x0, y0, x0, y1, w * 1.6)
    d_line(d, s, x1, y0, x1, y1, w * 1.6)
    for i in range(n):
        ya = y0 + (y1 - y0) * i / n
        yb = y0 + (y1 - y0) * (i + 1) / n
        d_line(d, s, x0, ya, x1, yb, w)
        d_line(d, s, x1, ya, x0, yb, w)
        d_line(d, s, x0, ya, x1, ya, w)


def h_truss(d, s, x0, x1, y, hh, n, w):
    d_line(d, s, x0, y, x1, y, w * 1.6)
    d_line(d, s, x0, y + hh, x1, y + hh, w * 1.6)
    for i in range(n):
        xa = x0 + (x1 - x0) * i / n
        xb = x0 + (x1 - x0) * (i + 1) / n
        d_line(d, s, xa, y, xb, y + hh, w)
        d_line(d, s, xa, y, xa, y + hh, w)


def blast_furnace(d, s, x, gy, sc=1.0):
    k = sc
    # main shaft
    d_poly(d, s, [(x - 48 * k, gy), (x - 48 * k, gy - 180 * k), (x - 34 * k, gy - 330 * k),
                  (x + 34 * k, gy - 330 * k), (x + 48 * k, gy - 180 * k), (x + 48 * k, gy)])
    # top structure
    d_rect(d, s, x - 40 * k, gy - 360 * k, x + 40 * k, gy - 330 * k)
    d_rect(d, s, x - 12 * k, gy - 470 * k, x + 12 * k, gy - 360 * k)
    lattice(d, s, x - 30 * k, gy - 440 * k, x + 30 * k, gy - 360 * k, 3, 2.2 * k)
    # uptakes
    for dx in (-26, 26):
        d_line(d, s, x + dx * k, gy - 330 * k, x + dx * 1.3 * k, gy - 430 * k, 9 * k)
    # downcomer to dust catcher
    d_line(d, s, x + 10 * k, gy - 440 * k, x + 150 * k, gy - 230 * k, 14 * k)
    d_rect(d, s, x + 125 * k, gy - 235 * k, x + 175 * k, gy - 110 * k)
    d_poly(d, s, [(x + 125 * k, gy - 110 * k), (x + 175 * k, gy - 110 * k), (x + 155 * k, gy - 60 * k), (x + 145 * k, gy - 60 * k)])
    d_line(d, s, x + 150 * k, gy - 60 * k, x + 150 * k, gy, 8 * k)
    # platforms
    for yy in (180, 250):
        d_rect(d, s, x - 75 * k, gy - yy * k - 4 * k, x + 75 * k, gy - yy * k + 4 * k)
    # hot stoves
    for i in range(4):
        sx = x - 120 * k - i * 62 * k
        sh = 290 * k
        d_rect(d, s, sx - 24 * k, gy - sh, sx + 24 * k, gy)
        d_ell(d, s, sx, gy - sh, 24 * k, 22 * k)
    d_line(d, s, x - 330 * k, gy - 150 * k, x - 48 * k, gy - 150 * k, 10 * k)  # hot blast main
    # skip incline
    d_line(d, s, x + 40 * k, gy - 350 * k, x + 420 * k, gy, 12 * k)
    for i in range(8):
        q = i / 8
        px, py = x + 40 * k + q * 380 * k, gy - 350 * k + q * 350 * k
        d_line(d, s, px, py, px, gy, 3 * k)
    # cast house shed
    d_rect(d, s, x - 110 * k, gy - 90 * k, x + 110 * k, gy)
    d_poly(d, s, [(x - 120 * k, gy - 90 * k), (x, gy - 125 * k), (x + 120 * k, gy - 90 * k)])


def shed(d, s, x, gy, w, h, teeth=5):
    d_rect(d, s, x, gy - h, x + w, gy)
    tw = w / teeth
    for i in range(teeth):
        d_poly(d, s, [(x + i * tw, gy - h), (x + i * tw, gy - h - tw * 0.45), (x + (i + 1) * tw, gy - h)])


def gantry(d, s, x, gy, w, h):
    d_line(d, s, x, gy, x, gy - h, 6)
    d_line(d, s, x + w, gy, x + w, gy - h, 6)
    h_truss(d, s, x - 40, x + w + 40, gy - h - 26, 26, 12, 2)
    d_rect(d, s, x + w * 0.4, gy - h, x + w * 0.4 + 26, gy - h + 18)
    d_line(d, s, x + w * 0.4 + 13, gy - h + 18, x + w * 0.4 + 13, gy - h + 120, 1.5)


def tower_crane(d, s, x, gy, h, jib):
    lattice(d, s, x - 9, gy - h, x + 9, gy, int(h / 22), 1.6)
    h_truss(d, s, x - jib * 0.3, x + jib, gy - h - 16, 16, int(jib / 24), 1.4)
    d_rect(d, s, x - jib * 0.3, gy - h, x - jib * 0.3 + 34, gy - h + 26)
    d_poly(d, s, [(x - 6, gy - h - 16), (x, gy - h - 60), (x + 6, gy - h - 16)])
    d_line(d, s, x, gy - h - 60, x + jib * 0.8, gy - h - 16, 1.2)
    d_line(d, s, x, gy - h - 60, x - jib * 0.3, gy - h - 16, 1.2)
    d_line(d, s, x + jib * 0.62, gy - h, x + jib * 0.62, gy - h + 160, 1.2)


def pipe_bridge(d, s, x0, x1, y, gy, th=8, post=90):
    d_rect(d, s, x0, y - th, x1, y)
    d_rect(d, s, x0, y + 6, x1, y + 6 + th * 0.6)
    xx = x0
    while xx < x1:
        d_line(d, s, xx, y, xx, gy, 4)
        xx += post


def apartment(d, s, x, gy, w, h, floors, cols, rng, broken=True):
    top = gy - h
    pts = [(x, gy), (x, top)]
    if broken:
        n = 6
        for i in range(1, n):
            pts.append((x + w * i / n, top + rng.uniform(0, h * 0.12) * (rng.random() < 0.5)))
    pts += [(x + w, top + (rng.uniform(0, h * 0.2) if broken else 0)), (x + w, gy)]
    d_poly(d, s, pts)
    fh = h / floors
    cw = w / cols
    for f in range(1, floors):
        for c in range(cols):
            if rng.random() < 0.75:
                wx = x + c * cw + cw * 0.25
                wy = top + f * fh + fh * 0.25
                d_rect(d, s, wx, wy, wx + cw * 0.5, wy + fh * 0.45, fill=0)


def house(d, s, x, gy, w, h, rng):
    d_rect(d, s, x, gy - h, x + w, gy)
    rh = h * rng.uniform(0.5, 0.8)
    d_poly(d, s, [(x - 8, gy - h), (x + w / 2, gy - h - rh), (x + w + 8, gy - h)])
    if rng.random() < 0.6:
        d_rect(d, s, x + w * 0.7, gy - h - rh * 0.9, x + w * 0.7 + 10, gy - h - rh * 0.3)
    for c in range(2):
        wx = x + w * (0.2 + 0.4 * c)
        d_rect(d, s, wx, gy - h * 0.7, wx + w * 0.18, gy - h * 0.35, fill=0)


def church(d, s, x, gy, sc=1.0):
    k = sc
    d_rect(d, s, x - 60 * k, gy - 110 * k, x + 60 * k, gy)
    d_poly(d, s, [(x - 66 * k, gy - 110 * k), (x, gy - 150 * k), (x + 66 * k, gy - 110 * k)])
    d_rect(d, s, x - 22 * k, gy - 230 * k, x + 22 * k, gy - 110 * k)
    # onion dome
    pts = []
    for i in range(31):
        a = i / 30
        r = 30 * k * math.sin(math.pi * a) ** 0.8 * (1 - 0.3 * a)
        pts.append((x - r, gy - 230 * k - a * 70 * k))
    pts += [(2 * x - px, py) for px, py in pts[::-1]]
    d_poly(d, s, pts)
    d_line(d, s, x, gy - 300 * k, x, gy - 345 * k, 4 * k)
    d_line(d, s, x - 13 * k, gy - 330 * k, x + 13 * k, gy - 330 * k, 4 * k)
    d_line(d, s, x - 9 * k, gy - 314 * k, x + 9 * k, gy - 320 * k, 3 * k)


def power_line(d, s, xs, gy, h, sag=40):
    tops = []
    for x in xs:
        d_line(d, s, x, gy, x, gy - h, 5)
        d_line(d, s, x - 34, gy - h + 14, x + 34, gy - h + 14, 4)
        d_line(d, s, x - 24, gy - h + 34, x + 24, gy - h + 34, 3)
        tops.append(x)
    for (a, b) in zip(tops[:-1], tops[1:]):
        for off, yy in ((-30, 14), (30, 14), (0, 34)):
            pts = []
            for i in range(25):
                q = i / 24
                px = a + off + (b - a) * q
                py = gy - h + yy + sag * 4 * q * (1 - q)
                pts.append((px * s, py * s))
            d.line(pts, fill=255, width=max(1, int(1.3 * s)))


def pine(d, s, x, gy, h, rng, w=None):
    w = w or h * rng.uniform(0.28, 0.38)
    tiers = int(rng.integers(6, 10))
    d_line(d, s, x, gy, x, gy - h, max(2, h * 0.02))
    for i in range(tiers):
        q = i / tiers
        ty = gy - h * 0.12 - q * h * 0.88
        tw = w * (1 - q) ** 0.9 * rng.uniform(0.85, 1.1)
        th = h * 0.88 / tiers * 1.8
        pts = [(x, ty - th)]
        # jagged branch edge
        for j in range(5):
            f = (j + 1) / 5
            pts.append((x + tw / 2 * f * rng.uniform(0.85, 1.1), ty - th + th * f + rng.uniform(-3, 3)))
        pts.append((x - tw / 2, ty + rng.uniform(-3, 3)))
        pts = pts[:1] + pts[1:-1] + [(x - tw / 2 * f2 * rng.uniform(.85, 1.1), ty - th + th * f2) for f2 in (1, .8, .6, .4, .2)]
        d_poly(d, s, pts)


def bare_tree(d, s, x, gy, h, rng, depth=5):
    def br(x0, y0, ang, ln, wd, dp):
        x1 = x0 + math.cos(ang) * ln
        y1 = y0 - math.sin(ang) * ln
        d_line(d, s, x0, y0, x1, y1, wd)
        if dp > 0:
            for _ in range(2 if dp < depth else 3):
                br(x1, y1, ang + rng.uniform(-0.6, 0.6), ln * rng.uniform(0.6, 0.78), wd * 0.65, dp - 1)
    br(x, gy, math.pi / 2 + rng.uniform(-.08, .08), h * 0.35, max(2, h * 0.03), depth)


# ---------------------------------------------------------------- survivor figure
def figure_mask(height, pose='stand', phase=0.0, ss_=3, facing=1, helmet=False):
    """returns float mask (h,w) and foot anchor (x,y) in mask px. Seen from behind (stand/walk) or profile (sit)."""
    Hh = height
    Wd = int(Hh * 0.75)
    im = Image.new('L', (Wd * ss_, int(Hh * 1.08) * ss_), 0)
    d = ImageDraw.Draw(im)
    s = ss_
    cx = Wd / 2
    U = Hh  # unit

    def P(x, y):
        return (cx + x * U * facing, y * U)

    def poly(pts):
        d.polygon([(px * s, py * s) for px, py in (P(x, y) for x, y in pts)], fill=255)

    def ell(x, y, rx, ry):
        px, py = P(x, y)
        d.ellipse([(px - rx * U) * s, (py - ry * U) * s, (px + rx * U) * s, (py + ry * U) * s], fill=255)

    def limb(x0, y0, x1, y1, w0, w1):
        px0, py0 = P(x0, y0)
        px1, py1 = P(x1, y1)
        dx, dy = px1 - px0, py1 - py0
        L = math.hypot(dx, dy) + 1e-6
        nx, ny = -dy / L, dx / L
        a, b = w0 * U / 2, w1 * U / 2
        d.polygon([((px0 + nx * a) * s, (py0 + ny * a) * s), ((px1 + nx * b) * s, (py1 + ny * b) * s),
                   ((px1 - nx * b) * s, (py1 - ny * b) * s), ((px0 - nx * a) * s, (py0 - ny * a) * s)], fill=255)
        d.ellipse([(px1 - b) * s, (py1 - b) * s, (px1 + b) * s, (py1 + b) * s], fill=255)

    if pose in ('stand', 'walk'):
        sw = math.sin(phase * 2 * math.pi) if pose == 'walk' else 0.0
        bob = abs(math.cos(phase * 2 * math.pi)) * 0.008 if pose == 'walk' else 0
        y0 = 0.02 + bob
        # legs (from behind, walking: legs alternate length / slight spread)
        for side, ph in ((-1, sw), (1, -sw)):
            hipx, hipy = side * 0.045, 0.53 + y0
            fx = side * 0.06 + ph * 0.015
            fy = 0.985 - max(0, ph) * 0.035
            kx, ky = side * 0.052 + ph * 0.01, 0.76 + y0 - max(0, ph) * 0.02
            limb(hipx, hipy, kx, ky, 0.075, 0.06)
            limb(kx, ky, fx, fy, 0.06, 0.05)
            ell(fx, fy + 0.005, 0.038, 0.018)
        # torso / jacket
        poly([(-0.125, 0.165 + y0), (0.125, 0.165 + y0), (0.115, 0.42 + y0), (0.12, 0.58 + y0),
              (-0.12, 0.58 + y0), (-0.115, 0.42 + y0)])
        # shoulders rounding
        ell(-0.1, 0.19 + y0, 0.05, 0.04)
        ell(0.1, 0.19 + y0, 0.05, 0.04)
        # arms
        for side, ph in ((-1, -sw), (1, sw)):
            limb(side * 0.13, 0.19 + y0, side * 0.15 + ph * 0.012, 0.36 + y0, 0.055, 0.048)
            limb(side * 0.15 + ph * 0.012, 0.36 + y0, side * 0.14 + ph * 0.03, 0.52 + y0, 0.048, 0.04)
        if helmet:
            # plate carrier + small assault pack + belt pouches
            poly([(-0.14, 0.18 + y0), (0.14, 0.18 + y0), (0.135, 0.43 + y0), (-0.135, 0.43 + y0)])
            poly([(-0.085, 0.2 + y0), (0.085, 0.2 + y0), (0.09, 0.4 + y0), (-0.09, 0.4 + y0)])
            for px in (-0.1, -0.035, 0.035, 0.1):
                poly([(px - 0.028, 0.45 + y0), (px + 0.028, 0.45 + y0), (px + 0.026, 0.53 + y0), (px - 0.026, 0.53 + y0)])
            poly([(-0.04, 0.17 + y0), (0.04, 0.17 + y0), (0.035, 0.12 + y0), (-0.035, 0.12 + y0)])
            ell(0, 0.095 + y0, 0.05, 0.058)
            ell(0, 0.062 + y0, 0.074, 0.058)       # helmet dome
            poly([(-0.08, 0.075 + y0), (0.08, 0.075 + y0), (0.07, 0.1 + y0), (-0.07, 0.1 + y0)])
            ell(-0.07, 0.1 + y0, 0.02, 0.026)       # headset cups
            ell(0.07, 0.1 + y0, 0.02, 0.026)
        else:
            # backpack
            poly([(-0.105, 0.18 + y0), (0.105, 0.18 + y0), (0.115, 0.46 + y0), (0.1, 0.49 + y0), (-0.1, 0.49 + y0), (-0.115, 0.46 + y0)])
            ell(0, 0.17 + y0, 0.115, 0.032)   # bedroll
            poly([(-0.07, 0.36 + y0), (0.07, 0.36 + y0), (0.075, 0.47 + y0), (-0.075, 0.47 + y0)])
            # neck + hood
            poly([(-0.04, 0.17 + y0), (0.04, 0.17 + y0), (0.035, 0.12 + y0), (-0.035, 0.12 + y0)])
            ell(0, 0.08 + y0, 0.058, 0.07)
            poly([(-0.052, 0.06 + y0), (0.0, -0.005 + y0), (0.05, 0.06 + y0)])
        # rifle slung across the back, barrel over right shoulder
        limb(-0.12, 0.6 + y0, 0.15, -0.03 + y0, 0.026, 0.016)
        limb(-0.06, 0.47 + y0, -0.03, 0.43 + y0, 0.05, 0.05)  # mag / stock bulk
    else:  # sit, profile facing +x
        y0 = 0.30
        # log
        # torso leaning forward
        poly([(-0.10, 0.36 + y0), (0.02, 0.36 + y0), (0.07, 0.05 + y0), (-0.06, 0.02 + y0)])
        # backpack behind
        poly([(-0.17, 0.08 + y0), (-0.05, 0.05 + y0), (-0.05, 0.32 + y0), (-0.18, 0.33 + y0)])
        # head with hood
        ell(0.075, 0.0 + y0, 0.065, 0.07)
        poly([(0.0, 0.02 + y0), (0.03, -0.06 + y0), (0.09, -0.075 + y0), (0.06, 0.06 + y0)])
        poly([(-0.06, 0.05 + y0), (0.02, 0.0 + y0), (0.1, 0.05 + y0), (0.06, 0.1 + y0)])
        # thighs to knees
        limb(-0.02, 0.33 + y0, 0.2, 0.25 + y0, 0.09, 0.07)
        # shins down
        limb(0.2, 0.25 + y0, 0.21, 0.52 + y0, 0.065, 0.05)
        ell(0.235, 0.53 + y0, 0.045, 0.02)
        # arms resting on knees, hands to fire
        limb(0.03, 0.09 + y0, 0.15, 0.22 + y0, 0.05, 0.045)
        limb(0.15, 0.22 + y0, 0.28, 0.2 + y0, 0.045, 0.035)
        # rifle leaning
        limb(-0.25, 0.53 + y0, -0.12, -0.05 + y0, 0.022, 0.016)
    m = np.asarray(im.resize((Wd, int(Hh * 1.08)), Image.Resampling.LANCZOS), np.float32) / 255
    foot = (Wd / 2, Hh * 0.995) if pose != 'sit' else (Wd / 2, Hh * (0.30 + 0.55))
    return m, foot


def blur_np(a, r):
    if a.ndim == 2:
        return gaussian_filter(a.astype(np.float32), r)
    return gaussian_filter(a.astype(np.float32), (r, r, 0))


def blur_fast(a, r, down=4):
    """blur via downsample (for big glow)."""
    h, w = a.shape[:2]
    if a.ndim == 2:
        sm = np.asarray(Image.fromarray(a.astype(np.float32), 'F').resize((w // down, h // down), Image.BILINEAR), np.float32)
        sm = gaussian_filter(sm, r / down)
        return np.asarray(Image.fromarray(sm, 'F').resize((w, h), Image.BILINEAR), np.float32)
    return np.dstack([blur_fast(a[..., c], r, down) for c in range(a.shape[2])])


def paste_mask(dst_shape, m, x, y):
    """place mask m with top-left (x,y) (ints) into zero array of dst_shape"""
    out = np.zeros(dst_shape, np.float32)
    h, w = m.shape
    x0, y0 = max(0, x), max(0, y)
    x1, y1 = min(dst_shape[1], x + w), min(dst_shape[0], y + h)
    if x1 > x0 and y1 > y0:
        out[y0:y1, x0:x1] = m[y0 - y:y1 - y, x0 - x:x1 - x]
    return out


# ---------------------------------------------------------------- particles
class Snow:
    def __init__(self, n, seed, size=(1.2, 3.2), speed=(60, 160), wind=-30, wob=20, area=(W, H), alpha=(0.35, 0.9)):
        r = np.random.default_rng(seed)
        self.x = r.uniform(0, area[0], n)
        self.y = r.uniform(0, area[1], n)
        self.s = r.uniform(*size, n)
        self.v = r.uniform(*speed, n) * (self.s / size[1]) ** 0.5
        self.ph = r.uniform(0, 6.28, n)
        self.fr = r.uniform(0.3, 1.2, n)
        self.a = r.uniform(*alpha, n)
        self.wind, self.wob = wind, wob
        self.area = area

    def draw(self, t, scale=1.0, wind_mul=1.0):
        aw, ah = self.area
        w, h = int(aw * scale), int(ah * scale)
        im = Image.new('L', (w, h), 0)
        d = ImageDraw.Draw(im)
        xs = (self.x + self.wind * wind_mul * t + self.wob * np.sin(self.ph + self.fr * t)) % aw
        ys = (self.y + self.v * t) % ah
        for x, y, s, a in zip(xs * scale, ys * scale, self.s * scale, self.a):
            d.ellipse([x - s, y - s, x + s, y + s], fill=int(255 * a))
        return im


def grain_bank(n=8, seed=3):
    r = np.random.default_rng(seed)
    bank = []
    for i in range(n):
        g = r.standard_normal((H // 2, W // 2)).astype(np.float32)
        g = np.asarray(Image.fromarray(g, 'F').resize((W, H), Image.BILINEAR), np.float32)
        bank.append(g)
    return bank


def vignette(strength=0.55):
    yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
    nx = (xx - W / 2) / (W / 2)
    ny = (yy - H / 2) / (H / 2)
    r = np.sqrt(nx ** 2 * 0.9 + ny ** 2 * 0.75)
    return (1 - strength * smoothstep(0.45, 1.35, r))[..., None].astype(np.float32)


def grade(f, sat=0.75, contrast=0.18, sh=(-0.01, 0.005, 0.02), hi=(0.01, 0.01, 0.0), lift=GRAPHITE, exposure=1.0):
    f = f * exposure
    lum = f[..., 0] * 0.2126 + f[..., 1] * 0.7152 + f[..., 2] * 0.0722
    f = lum[..., None] + (f - lum[..., None]) * sat
    w_sh = (1 - lum)[..., None] ** 2
    w_hi = lum[..., None] ** 2
    f = f + np.array(sh, np.float32) * w_sh + np.array(hi, np.float32) * w_hi
    f = np.clip(f, 0, 1.5)
    f = f / (1 + 0.15 * f) * 1.12  # soft shoulder
    f = np.clip(f, 0, 1)
    f = f ** 1.12
    f = f + contrast * (f - 0.5) * (1 - np.abs(2 * f - 1)) * 1.0
    return lift + np.clip(f, 0, 1) * (1 - lift)


def god_rays(f, cx, cy, strength=0.5, thresh=0.3, col=None, n=14, decay=0.035):
    d = 4
    h, w = H // d, W // d
    lum = f[::d, ::d].mean(-1)
    b = np.clip((lum - thresh) / (1 - thresh), 0, 1).astype(np.float32)
    im = Image.fromarray(b, 'F')
    acc = np.zeros((h, w), np.float32)
    ccx, ccy = cx / d, cy / d
    for k in range(n):
        z = 1 + decay * k
        a = 1 / z
        data = (a, 0, ccx - ccx * a, 0, a, ccy - ccy * a)
        acc += np.asarray(im.transform((w, h), Image.Transform.AFFINE, data, resample=Image.Resampling.BILINEAR), np.float32) * (1 - k / n)
    acc /= n / 2
    acc = gaussian_filter(acc, 1.5)
    up = np.asarray(Image.fromarray(acc, 'F').resize((W, H), Image.BILINEAR), np.float32)
    col = STEEL if col is None else col
    return f + up[..., None] * col * strength
