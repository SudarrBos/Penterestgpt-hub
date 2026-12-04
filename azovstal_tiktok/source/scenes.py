import numpy as np, math, sys, os
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, os.path.dirname(__file__))
from gfx import *

FOG_COL = hexf('#5d6872')
HOR = hexf('#56616c')
SKY_TOP = hexf('#07080a')
SKY_MID = hexf('#191d23')
SIL = hexf('#0d0f12')

LW, LH = 1400, 2300   # layer size (bigger than frame for camera moves)
GY = 1330             # ground line in layer coords (frame centre = LH/2 = 1150)


def depth_col(depth):
    """atmospheric perspective: depth 0 (near) -> 1 (far)"""
    return SIL * (1 - depth) + FOG_COL * depth * 0.92


def ground_layer(seed, y_top, col_top=hexf('#69737c'), col_bot=hexf('#0c0e11'), hills=40, w=LW, h=LH, rough=0.5):
    r = np.random.default_rng(seed)
    im, d, s = mask_canvas(w, h, 1)
    xs = np.linspace(0, w, 60)
    n = np.cumsum(r.normal(0, hills / 6, 60))
    n = n - n.mean()
    ys = y_top + n * rough + hills * np.sin(xs / w * math.pi * r.uniform(1, 2.5) + r.uniform(0, 6))
    d_poly(d, 1, [(0, h)] + list(zip(xs, ys)) + [(w, h)])
    m = mask_finish(im, w, h)
    nz = vnoise(w, h, 90, 5, seed + 5)
    lay = colorize(m, col_top, col_bot, y_top - 10, y_top + 620, nz, 0.4)
    return lay


def fog_tex(seed, w=W * 2, h=H):
    return vnoise(w, h, 380, 5, seed) * 0.75 + vnoise(w, h, 120, 3, seed + 9) * 0.25


def apply_fog(f, tex, t, speed, amount_profile, col=FOG_COL, strength=1.0):
    x0 = int(speed * t) % W
    sl = tex[:, x0:x0 + W]
    a = np.clip((sl - 0.3) * 1.5, 0, 1) * amount_profile * strength
    return f * (1 - a[..., None]) + col * a[..., None]


def vprofile(y_center, width, peak, base=0.0):
    yy = np.arange(H, dtype=np.float32)[:, None]
    return (base + peak * np.exp(-((yy - y_center) / width) ** 2)).astype(np.float32)


def add_snow(f, snow_far, snow_near, t, wind_mul=1.0, bright=0.85, near_bright=0.6, col=None):
    col = STEEL if col is None else col
    m = np.asarray(snow_far.draw(t, 1.0, wind_mul), np.float32) / 255
    f = f + (col - f) * (m[..., None] * bright)
    if snow_near is not None:
        mi = snow_near.draw(t, 0.5, wind_mul).filter(ImageFilter.GaussianBlur(2.2)).resize((W, H), Image.BILINEAR)
        mn = np.asarray(mi, np.float32) / 255
        f = f + (col - f) * (mn[..., None] * near_bright)
    return f


def rim_light(mask, col, strength, dx=0, dy=6, r=2.0):
    sh = np.roll(np.roll(mask, dy, 0), dx, 1)
    rim = np.clip(mask - sh, 0, 1)
    rim = blur_np(rim, r) * 1.5
    return rim[..., None] * col * strength


# =================================================================== SCENE A: lone survivor intro
class SceneA:
    def __init__(self):
        sk, self.cloud = sky(LW, LH, SKY_TOP, SKY_MID, HOR * 1.05, GY - 60, seed=11, cloud_amt=0.55)
        self.sky = Layer(sk, 0.15)
        # far industrial ruins on horizon
        im, d, s = mask_canvas(LW, LH)
        r = np.random.default_rng(4)
        g = GY - 40
        for x, h in [(380, 380), (440, 300), (980, 340), (1040, 420)]:
            chimney(d, s, x, g, 26, h)
        cooling_tower(d, s, 720, g, 200, 250)
        cooling_tower(d, s, 560, g, 150, 190)
        blast_furnace(d, s, 1180, g, 0.6)
        shed(d, s, 120, g, 260, 60, 6)
        shed(d, s, 820, g, 180, 50, 4)
        pipe_bridge(d, s, 250, 900, g - 70, g, 6, 70)
        self.lights = [(380, g - 388), (1040, g - 428), (440, g - 308)]
        m = mask_finish(im, LW, LH)
        self.far = Layer(colorize(m, depth_col(0.72), depth_col(0.9), g - 300, g), 0.35)
        # mid: pine line
        im, d, s = mask_canvas(LW, LH)
        x = -20
        while x < LW + 20:
            pine(d, s, x, GY + 30, r.uniform(90, 170), r)
            x += r.uniform(14, 40)
        m = mask_finish(im, LW, LH)
        self.mid = Layer(colorize(m, depth_col(0.45), depth_col(0.6), GY - 120, GY + 40), 0.55)
        self.ground = Layer(ground_layer(3, GY + 26, hills=14, rough=0.2), 0.7)
        self.fig, foot = figure_mask(400, 'stand')
        self.fig_xy = (int(W / 2 - foot[0]), int(1395 - foot[1]))
        self.fog = fog_tex(21)
        self.snow_f = Snow(520, 1, size=(0.8, 2.2), speed=(50, 120), wind=-40)
        self.snow_n = Snow(40, 2, size=(2.5, 6), speed=(120, 200), wind=-60, area=(W // 2 * 2, H))
        self.skymask = (1 - smoothstep(900, 1250, np.arange(H, dtype=np.float32)))[:, None]

    def flash(self, t):
        v = 0.0
        for t0, a in ((0.22, 1.0), (0.38, 0.6), (3.42, 0.8), (3.55, 0.5)):
            if t >= t0:
                v += a * math.exp(-(t - t0) * 9)
        return v

    def render(self, t):
        zoom = 1.0 + 0.11 * ease_out(t / 6.5)
        f = compose([self.sky, self.far, self.mid, self.ground], zoom, 0, -40 * t / 6)
        fl = self.flash(t)
        f = f + fl * 0.55 * self.skymask[..., None] * HOR * 1.6
        # red aviation lights on chimneys (blink)
        f = apply_fog(f, self.fog, t, 18, vprofile(1150, 200, 0.45, 0.03))
        f = god_rays(f, W / 2, 1080, 0.35 + 0.8 * fl, 0.28)
        # figure (rendered in frame space with matching zoom)
        z = zoom
        fm = self.fig
        fh, fw = fm.shape
        sz = (int(fw * z), int(fh * z))
        fmz = np.asarray(Image.fromarray(fm, 'F').resize(sz, Image.BILINEAR), np.float32)
        cx, cy = W / 2, H / 2
        fx = int(cx + (self.fig_xy[0] - cx) * z)
        fy = int(cy + (self.fig_xy[1] + 40 * t / 6 * 0 - cy) * z)
        M = paste_mask((H, W), fmz, fx, fy)
        col = hexf('#0b0c0f')
        f = f * (1 - M[..., None]) + col * M[..., None]
        f = f + rim_light(M, STEEL, 0.18 + 0.9 * fl, dy=4, r=1.2)
        f = add_snow(f, self.snow_f, self.snow_n, t, 1.0, 0.75, 0.5)
        return f


# =================================================================== SCENE B: industrial zone + monogram
class SceneB:
    def __init__(self, seed=5, dusk=False):
        hor = HOR * (hexf('#6a6564') / HOR if dusk else 1)
        sk, _ = sky(LW + 400, LH, SKY_TOP, SKY_MID, hor, GY - 80, seed=seed + 30, cloud_amt=0.5)
        self.sky = Layer(sk, 0.1)
        r = np.random.default_rng(seed)
        L = []
        # far layer
        im, d, s = mask_canvas(LW + 400, LH)
        g = GY - 60
        cooling_tower(d, s, 300, g, 230, 300)
        for x, h in [(150, 470), (210, 420), (1450, 500), (1520, 450), (900, 380)]:
            chimney(d, s, x, g, 30, h)
        shed(d, s, 500, g, 400, 90, 8)
        tank(d, s, 1100, g, 120, 140)
        tank(d, s, 1240, g, 90, 110)
        self.lights = [(150, g - 478), (1450, g - 508), (210, g - 428), (900, g - 388)]
        m = mask_finish(im, LW + 400, LH)
        L.append(Layer(colorize(m, depth_col(0.62), depth_col(0.85), g - 400, g), 0.3))
        # mid layer: blast furnace complex
        im, d, s = mask_canvas(LW + 400, LH)
        g = GY + 20
        blast_furnace(d, s, 820, g, 1.35)
        gantry(d, s, 60, g, 300, 260)
        pipe_bridge(d, s, 1150, 1800, g - 200, g, 12, 110)
        pipe_bridge(d, s, 0, 400, g - 120, g, 9, 90)
        shed(d, s, 1250, g, 450, 160, 6)
        chimney(d, s, 1650, g, 50, 640)
        self.lights.append((1650, g - 650))
        m = mask_finish(im, LW + 400, LH)
        L.append(Layer(colorize(m, depth_col(0.3), depth_col(0.5), g - 500, g), 0.6))
        # near: rusted fence + debris
        im, d, s = mask_canvas(LW + 400, LH)
        g = GY + 330
        d_rect(d, s, 0, g, LW + 400, LH)
        x = 0
        while x < LW + 400:
            hh = r.uniform(150, 230)
            d_line(d, s, x, g, x + r.uniform(-8, 8), g - hh, 7)
            x += r.uniform(110, 170)
        for yy in (g - 140, g - 70):
            pts = [(xx * s, (yy + 8 * math.sin(xx / 37)) * s) for xx in range(0, LW + 400, 20)]
            d.line(pts, fill=255, width=3 * s)
        m = mask_finish(im, LW + 400, LH)
        nz = vnoise(LW + 400, LH, 80, 4, seed + 3)
        L.append(Layer(colorize(m, hexf('#3a4148'), hexf('#121417'), g - 10, g + 300, nz, 0.5), 1.0))
        self.layers = [self.sky] + L
        self.fog = fog_tex(seed + 40)
        self.snow_f = Snow(420, seed + 1, size=(0.8, 2.0), speed=(40, 100), wind=-70)
        self.snow_n = Snow(30, seed + 2, size=(2.5, 6), speed=(100, 180), wind=-90)

    def render(self, t, pan_speed=-26, zoom0=1.04):
        f = compose(self.layers, zoom0 + 0.015 * t, pan_speed * t, 0)
        f = apply_fog(f, self.fog, t, 30, vprofile(1250, 220, 0.5, 0.03))
        # blinking crimson lights
        glow = np.zeros((H, W), np.float32)
        on = 0.5 + 0.5 * math.sin(t * 2 * math.pi * 0.55)
        for (lx, ly), p in zip(self.lights, [0.3, 0.3, 0.3, 0.3, 0.6]):
            z = 1 + (zoom0 + 0.015 * t - 1) * p
            fx = W / 2 + (lx - (LW + 400) / 2 - pan_speed * t * p) * z
            fy = H / 2 + (ly - LH / 2) * z
            if 0 <= fx < W and 0 <= fy < H:
                ix, iy = int(fx), int(fy)
                glow[max(0, iy - 2):iy + 3, max(0, ix - 2):ix + 3] = 1.0 * on
        g2 = blur_fast(glow, 14, 2) * 22 + blur_np(glow, 1.5) * 2
        f = f + np.clip(g2, 0, 2)[..., None] * CRIMSON
        f = add_snow(f, self.snow_f, self.snow_n, t, 1.0, 0.6, 0.45)
        return f


# =================================================================== forest walk
class SceneForest:
    def __init__(self, seed=8, night=False):
        r = np.random.default_rng(seed)
        sk, _ = sky(LW + 600, LH, SKY_TOP, SKY_MID * 1.1, HOR * 1.1, GY - 200, seed=seed, cloud_amt=0.3)
        self.layers = [Layer(sk, 0.1)]
        for depth, n_dense, hmin, hmax, p, gy in [(0.8, 22, 260, 420, 0.3, GY - 60), (0.55, 18, 380, 620, 0.55, GY + 10), (0.25, 9, 700, 1100, 0.85, GY + 130)]:
            im, d, s = mask_canvas(LW + 600, LH)
            x = -40
            while x < LW + 640:
                pine(d, s, x, gy, r.uniform(hmin, hmax), r)
                x += r.uniform(LW / n_dense * 0.5, LW / n_dense * 1.4)
            d_rect(d, s, 0, gy - 4, LW + 600, LH)
            m = mask_finish(im, LW + 600, LH)
            self.layers.append(Layer(colorize(m, depth_col(depth), depth_col(min(1, depth + 0.15)), gy - hmax, gy), p))
        self.layers.append(Layer(ground_layer(seed + 1, GY + 300, w=LW + 600, hills=20), 0.95))
        self.fog = fog_tex(seed + 7)
        self.snow_f = Snow(600, seed + 3, size=(0.8, 2.4), speed=(70, 150), wind=-50)
        self.snow_n = Snow(45, seed + 4, size=(3, 7), speed=(150, 230), wind=-80)
        self.night = night

    def render(self, t, walk=True, pan=-34, fig_x0=280, fig_speed=95, fig_h=330, fig_y=1560):
        f = compose(self.layers, 1.03, pan * t, 0)
        f = apply_fog(f, self.fog, t, 40, vprofile(1230, 240, 0.5, 0.04))
        if walk:
            m, foot = figure_mask(fig_h, 'walk', phase=t * 0.95, helmet=getattr(self, 'helmet', False))
            # walker seen from behind/side moving across
            x = int(fig_x0 + fig_speed * t - foot[0])
            y = int(fig_y - foot[1])
            M = paste_mask((H, W), m, x, y)
            f = f * (1 - M[..., None]) + hexf('#0c0d10') * M[..., None]
            f = f + rim_light(M, STEEL, 0.35, dy=4)
        f = add_snow(f, self.snow_f, self.snow_n, t, 1.2, 0.8, 0.55)
        return f


# =================================================================== abandoned town
class SceneTown:
    def __init__(self, seed=13, night=False):
        r = np.random.default_rng(seed)
        self.night = night
        top, mid, hor = (SKY_TOP * 0.6, SKY_MID * 0.6, HOR * 0.55) if night else (SKY_TOP, SKY_MID, HOR * 0.95)
        sk, _ = sky(LW + 600, LH, top, mid, hor, GY - 100, seed=seed, cloud_amt=0.5)
        self.layers = [Layer(sk, 0.1)]
        WW = LW + 600
        # far: apartment blocks + tower crane
        im, d, s = mask_canvas(WW, LH)
        g = GY - 40
        for x in range(80, WW, 260):
            apartment(d, s, x + r.uniform(-30, 30), g, r.uniform(150, 210), r.uniform(320, 520), 9, 5, r)
        tower_crane(d, s, 900, g, 620, 420)
        m = mask_finish(im, WW, LH)
        self.layers.append(Layer(colorize(m, depth_col(0.7), depth_col(0.85), g - 500, g), 0.35))
        # mid: houses, church, power line
        im, d, s = mask_canvas(WW, LH)
        g = GY + 60
        x = -30
        while x < WW:
            w = r.uniform(130, 200)
            house(d, s, x, g, w, r.uniform(90, 130), r)
            x += w + r.uniform(30, 120)
        church(d, s, 1100, g, 1.3)
        for _ in range(6):
            bare_tree(d, s, r.uniform(0, WW), g, r.uniform(200, 320), r)
        d_rect(d, s, 0, g - 2, WW, LH)
        m = mask_finish(im, WW, LH)
        self.layers.append(Layer(colorize(m, depth_col(0.4), depth_col(0.55), g - 400, g), 0.6))
        # near: power line + road edge
        im, d, s = mask_canvas(WW, LH)
        g = GY + 280
        power_line(d, s, [150, 720, 1290, 1860], g, 560, 60)
        m = mask_finish(im, WW, LH)
        self.layers.append(Layer(colorize(m, depth_col(0.12), depth_col(0.2), g - 600, g), 0.85))
        self.layers.append(Layer(ground_layer(seed + 2, GY + 290, w=WW, hills=12, col_top=hexf('#6f7982') * (0.6 if night else 1)), 0.9))
        self.fog = fog_tex(seed + 3)
        self.snow_f = Snow(380, seed + 5, size=(0.8, 2.0), speed=(50, 110), wind=-40)
        self.snow_n = Snow(30, seed + 6, size=(2.5, 6), speed=(120, 190), wind=-60)
        rr = np.random.default_rng(seed + 9)
        self.flashes = [(rr.uniform(0.0, 1.9), rr.uniform(150, 950), rr.uniform(980, 1230)) for _ in range(9)]
        self.tracers = [(rr.uniform(0.0, 1.8), rr.uniform(-200, 300), rr.uniform(950, 1200), rr.uniform(800, 1300), rr.uniform(-120, 60)) for _ in range(6)]

    def render(self, t, pan=-30, zoom=1.05, pvp=False):
        shake = (0, 0)
        if pvp:
            shake = (3 * math.sin(t * 53), 2 * math.sin(t * 41))
        f = compose(self.layers, zoom + 0.02 * t, pan * t, 0, shake)
        f = apply_fog(f, self.fog, t, 25, vprofile(1230, 220, 0.45 if not self.night else 0.3, 0.03))
        if pvp:
            light = np.zeros((H, W), np.float32)
            im = Image.new('L', (W, H), 0)
            d = ImageDraw.Draw(im)
            for (t0, x, y) in self.flashes:
                a = max(0.0, 1 - abs(t - t0) * 14)
                if a > 0:
                    d.ellipse([x - 5, y - 5, x + 5, y + 5], fill=int(255 * a))
            for (t0, x0, y0, dx, dy) in self.tracers:
                u = (t - t0) / 0.35
                if 0 <= u <= 1:
                    xa, ya = x0 + dx * u, y0 + dy * u
                    xb, yb = x0 + dx * max(0, u - 0.18), y0 + dy * max(0, u - 0.18)
                    d.line([(xb, yb), (xa, ya)], fill=230, width=3)
            m = np.asarray(im, np.float32) / 255
            glow = blur_fast(m, 24, 2) * 6
            warm = hexf('#ff6a3a')
            f = f + (m[..., None] * 1.2 + glow[..., None]) * (warm * 0.5 + CRIMSON * 0.5)
        f = add_snow(f, self.snow_f, self.snow_n, t, 1.0, 0.6, 0.45)
        return f


# =================================================================== campfire
class SceneFire:
    def __init__(self, seed=17):
        r = np.random.default_rng(seed)
        sk, _ = sky(LW, LH, SKY_TOP * 0.5, SKY_MID * 0.55, HOR * 0.45, GY - 200, seed=seed, cloud_amt=0.3)
        self.layers = [Layer(sk, 0.1)]
        for depth, hmin, hmax, p, gy, dens in [(0.75, 420, 640, 0.3, GY - 160, 24), (0.45, 700, 1000, 0.6, GY - 70, 12)]:
            im, d, s = mask_canvas(LW, LH)
            x = -40
            while x < LW + 40:
                pine(d, s, x, gy, r.uniform(hmin, hmax), r)
                x += r.uniform(LW / dens * 0.5, LW / dens * 1.3)
            d_rect(d, s, 0, gy - 4, LW, LH)
            m = mask_finish(im, LW, LH)
            self.layers.append(Layer(colorize(m, depth_col(depth) * 0.85, depth_col(depth) * 0.6, gy - hmax, gy), p))
        self.layers.append(Layer(ground_layer(seed + 2, GY - 210, col_top=hexf('#4a5158'), col_bot=hexf('#0c0e11'), hills=10), 0.9))
        self.fog = fog_tex(seed + 4)
        self.fig, self.foot = figure_mask(520, 'sit')
        self.fire_xy = (650, 1250)
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        self.rad = np.sqrt((xx - self.fire_xy[0]) ** 2 + ((yy - self.fire_xy[1]) * 1.3) ** 2)
        self.sparks = [(r.uniform(0, 5), r.uniform(-30, 30), r.uniform(120, 260), r.uniform(0.9, 2.2), r.uniform(0, 6)) for _ in range(70)]
        self.snow_f = Snow(260, seed + 5, size=(0.8, 1.8), speed=(40, 90), wind=-20)
        self.logs = None

    def render(self, t, zoom=1.0):
        z = zoom + 0.03 * t
        f = compose(self.layers, z, -10 * t, 0)
        f = apply_fog(f, self.fog, t, 12, vprofile(1300, 260, 0.35, 0.03), col=FOG_COL * 0.6)
        flick = 0.82 + 0.1 * math.sin(t * 17) + 0.06 * math.sin(t * 29 + 1) + 0.05 * math.sin(t * 7.3)
        fx, fy = self.fire_xy
        warm = hexf('#ff8a3d')
        light = np.exp(-(self.rad / (520 * flick)) ** 2) * 1.0
        f = f * (1 + light[..., None] * warm * 1.4) + light[..., None] * warm * 0.08
        # seated figure, left of fire, profile facing fire
        fm = self.fig
        M = paste_mask((H, W), fm, int(fx - 330 - self.foot[0] + 0), int(fy + 10 - self.foot[1]))
        f = f * (1 - M[..., None]) + hexf('#0a0a0c') * M[..., None]
        f = f + rim_light(M, warm, 0.45 * flick, dx=-4, dy=0, r=1.5)
        # logs
        im = Image.new('L', (W, H), 0)
        d = ImageDraw.Draw(im)
        d.line([(fx - 70, fy + 22), (fx + 70, fy - 2)], fill=255, width=16)
        d.line([(fx - 60, fy - 4), (fx + 75, fy + 20)], fill=255, width=14)
        lm = np.asarray(im, np.float32) / 255
        f = f * (1 - lm[..., None]) + hexf('#1a1210') * lm[..., None]
        # flames (additive)
        im = Image.new('L', (W, H), 0)
        d = ImageDraw.Draw(im)
        rr = np.random.default_rng(int(t * 30))
        for i in range(9):
            ph = t * (3 + i * 0.7) + i
            hgt = (70 + 50 * math.sin(ph) + 30 * rr.random()) * flick
            wd = 18 + 10 * math.sin(ph * 1.3)
            cx = fx + (i - 4) * 10 + 6 * math.sin(ph * 2.1)
            d.polygon([(cx - wd, fy), (cx - wd * 0.4, fy - hgt * 0.6), (cx + 3 * math.sin(ph * 3), fy - hgt), (cx + wd * 0.4, fy - hgt * 0.6), (cx + wd, fy)], fill=int(150 + 80 * rr.random()))
        fl = np.asarray(im.filter(ImageFilter.GaussianBlur(5)), np.float32) / 255
        core = np.asarray(im.filter(ImageFilter.GaussianBlur(2)), np.float32) / 255
        f = f + fl[..., None] * hexf('#ff5a1f') * 1.3 + (core ** 2)[..., None] * hexf('#ffd29a') * 0.9
        # sparks
        im = Image.new('L', (W, H), 0)
        d = ImageDraw.Draw(im)
        for (t0, dx, sp, life, ph) in self.sparks:
            u = ((t - t0) % life) / life
            x = fx + dx + 40 * math.sin(ph + u * 6) * u
            y = fy - 40 - sp * u * life
            a = (1 - u) ** 1.5
            d.ellipse([x - 1.6, y - 1.6, x + 1.6, y + 1.6], fill=int(255 * a))
        sm = np.asarray(im, np.float32) / 255
        f = f + (sm + blur_np(sm, 3) * 3)[..., None] * hexf('#ff9a4a')
        f = add_snow(f, self.snow_f, None, t, 0.6, 0.35)
        return f


# =================================================================== dev feature cards (concept wireframes)
class SceneDev:
    def __init__(self):
        yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
        base = GRAPHITE * 1.0 + 0.035 * np.exp(-(((xx - W / 2) / 700) ** 2 + ((yy - 900) / 900) ** 2))[..., None]
        self.base = base.astype(np.float32)
        self.noise = vnoise(W, H, 300, 4, 77)

    def grid(self, t):
        im = Image.new('L', (W, H), 0)
        d = ImageDraw.Draw(im)
        off = (t * 18) % 60
        for x in range(0, W + 60, 60):
            d.line([(x - off, 0), (x - off, H)], fill=20, width=1)
        for y in range(0, H + 60, 60):
            d.line([(0, y + off), (W, y + off)], fill=20, width=1)
        for x in range(0, W + 240, 240):
            d.line([(x - off * 4 % 240, 0), (x - off * 4 % 240, H)], fill=34, width=1)
        return np.asarray(im, np.float32) / 255

    def render(self, t, kind, lt):
        f = self.base.copy() * (0.9 + 0.2 * self.noise[..., None])
        g = self.grid(t)
        f = f + g[..., None] * STEEL * 0.9
        im = Image.new('RGB', (W, H), (0, 0, 0))
        d = ImageDraw.Draw(im)
        p = ease_out(lt / 0.9)   # draw-on progress
        S = STEEL_T
        C = CRIMSON_T
        cx, cy = W // 2, 960

        def L(pts, col=S, w=3, prog=p):
            # progressive polyline
            n = len(pts) - 1
            k = prog * n
            for i in range(n):
                if k <= i:
                    break
                u = min(1, k - i)
                x0, y0 = pts[i]
                x1, y1 = pts[i + 1]
                d.line([(x0, y0), (x0 + (x1 - x0) * u, y0 + (y1 - y0) * u)], fill=col, width=w)

        def R(x0, y0, x1, y1, col=S, w=3, prog=p):
            L([(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)], col, w, prog)

        if kind == 'ui':
            R(150, 640, 930, 1260, S, 3)
            R(170, 660, 520, 1240, S, 2, p)
            for i in range(5):
                for j in range(6):
                    x = 560 + i * 72
                    y = 680 + j * 72
                    if i * 6 + j < p * 30:
                        d.rectangle([x, y, x + 62, y + 62], outline=S, width=2)
            for j in range(4):
                R(190, 690 + j * 120, 500, 790 + j * 120, S, 2, max(0, p * 1.4 - 0.2 - j * 0.1))
            d.rectangle([150, 640, 150 + int(780 * p), 646], fill=C)
        elif kind == 'mods':
            # gear wireframe
            for ring, teeth in ((210, 12), (130, 0)):
                pts = []
                for i in range(181):
                    a = i / 180 * 2 * math.pi
                    rr = ring + (18 if teeth and math.sin(a * teeth) > 0.3 else 0)
                    pts.append((cx + rr * math.cos(a + t * 0.3), cy + rr * math.sin(a + t * 0.3)))
                L(pts, S, 3)
            L([(cx - 330, cy + 330), (cx + 330, cy + 330)], C, 4)
            for k in range(6):
                y = cy + 380 + k * 34
                ww = [420, 300, 520, 260, 380, 200][k]
                d.rectangle([cx - 330, y, cx - 330 + int(ww * ss(0.2 + k * 0.08, 0.6 + k * 0.08, p)), y + 12], fill=(90, 96, 104))
        elif kind == 'build':
            # isometric wall panels assembling
            def iso(x, y, z):
                return (cx + (x - y) * 0.866 * 90, cy + 200 + (x + y) * 0.5 * 90 - z * 110)
            for gx in range(4):
                for gy_ in range(3):
                    L([iso(gx, gy_, 0), iso(gx + 1, gy_, 0), iso(gx + 1, gy_ + 1, 0), iso(gx, gy_ + 1, 0), iso(gx, gy_, 0)], (110, 116, 124), 2, ss(0, 0.5, p))
            for i, (a, b) in enumerate([((0, 0), (4, 0)), ((0, 0), (0, 3))]):
                for k in range(4 if a[1] == b[1] else 3):
                    pp = ss(0.2 + k * 0.12 + i * 0.1, 0.5 + k * 0.12 + i * 0.1, p)
                    if a[1] == b[1]:
                        x0, y0 = k, 0
                        x1, y1 = k + 1, 0
                    else:
                        x0, y0 = 0, k
                        x1, y1 = 0, k + 1
                    z = 1.0 * pp
                    L([iso(x0, y0, 0), iso(x1, y1, 0), iso(x1, y1, z), iso(x0, y0, z), iso(x0, y0, 0)], C if (k == 1 and i == 0) else S, 3, 1 if pp > 0 else 0)
        elif kind == 'lock':
            R(cx - 170, cy - 300, cx + 170, cy + 300, S, 4)
            R(cx - 130, cy - 260, cx + 130, cy - 170, S, 2)
            code = '• • • •'
            nd = int(min(4, lt * 3.5))
            dots = [(cx - 75 + i * 50, cy - 215) for i in range(4)]
            for i, (x, y) in enumerate(dots):
                if i < nd:
                    d.ellipse([x - 9, y - 9, x + 9, y + 9], fill=C)
                else:
                    d.ellipse([x - 9, y - 9, x + 9, y + 9], outline=(110, 116, 124), width=2)
            for i in range(3):
                for j in range(4):
                    x = cx - 105 + i * 105
                    y = cy - 110 + j * 100
                    if (j * 3 + i) < p * 12:
                        d.rectangle([x - 40, y - 36, x + 40, y + 36], outline=S, width=2)
            # shackle
            L([(cx - 90, cy - 300), (cx - 90, cy - 400)] + [(cx + 90 * math.cos(math.pi - a / 20 * math.pi), cy - 400 - 90 * math.sin(a / 20 * math.pi)) for a in range(21)] + [(cx + 90, cy - 300)], S, 6)
        elif kind == 'code':
            rr = np.random.default_rng(5)
            palette = [(110, 116, 124), (217, 221, 224), (197, 30, 50), (150, 156, 164)]
            x0, y0 = 150, 650
            d.rectangle([x0 - 30, y0 - 50, x0 + 810, y0 + 640], outline=(70, 75, 82), width=2)
            for k in range(3):
                d.ellipse([x0 - 10 + k * 26, y0 - 36, x0 + 6 + k * 26, y0 - 20], outline=(110, 116, 124), width=2)
            nlines = 15
            shown = lt * 9
            for i in range(nlines):
                if i > shown:
                    break
                y = y0 + i * 40
                d.text((x0, y - 6), f"{i + 1:02d}", fill=(70, 75, 82), font=font('mono', 22))
                x = x0 + 70 + int(rr.integers(0, 4)) * 36
                for j in range(int(rr.integers(2, 6))):
                    w = int(rr.integers(30, 150))
                    col = palette[int(rr.integers(0, 4))] if j else palette[3]
                    frac = min(1.0, shown - i) if i == int(shown) else 1.0
                    d.rectangle([x, y, x + int(w * frac), y + 14], fill=col)
                    x += w + 16
            cy_ = y0 + min(nlines - 1, int(shown)) * 40
            if int(t * 3) % 2 == 0:
                d.rectangle([x0 + 70, cy_ + 20, x0 + 82, cy_ + 34], fill=C)
        elif kind == 'progress':
            bx0, bx1, by = 160, 920, 960
            d.rectangle([bx0, by - 28, bx1, by + 28], outline=S, width=3)
            fillw = int((bx1 - bx0 - 12) * (0.35 + 0.25 * ss(0, 1.6, lt)))
            d.rectangle([bx0 + 6, by - 22, bx0 + 6 + fillw, by + 22], fill=C)
            for k in range(-2, 30):
                xx = bx0 + 6 + k * 40 + int(lt * 60) % 40
                if bx0 + 6 <= xx <= bx0 + fillw - 20:
                    d.line([(xx, by + 22), (xx + 20, by - 22)], fill=(225, 60, 80), width=6)
            for i, lab in enumerate(['ІДЕЯ', 'ПРОТОТИП', 'РОЗРОБКА', 'ТЕСТИ', 'ВІДКРИТТЯ']):
                x = bx0 + i * (bx1 - bx0) / 4
                d.line([(x, by + 50), (x, by + 70)], fill=S, width=2)
                f_ = font('inter', 24, 'Medium')
                d.text((x - f_.getlength(lab) / 2, by + 82), lab, fill=(217, 221, 224) if i <= 2 else (110, 116, 124), font=f_)
        elif kind == 'econ':
            vals = [0.45, 0.62, 0.5, 0.7, 0.58, 0.66, 0.6]
            for i, v in enumerate(vals):
                x = cx - 330 + i * 100
                hh = 420 * v * ss(0.1 + i * 0.07, 0.5 + i * 0.07, p)
                d.rectangle([x, cy + 260 - hh, x + 60, cy + 260], outline=S, width=2)
            L([(cx - 380, cy + 262), (cx + 380, cy + 262)], S, 3)
            pts = [(cx - 300 + i * 100, cy + 260 - 420 * v - 40) for i, v in enumerate(vals)]
            L(pts, C, 4, ss(0.3, 1.0, p))
        a = np.asarray(im, np.float32) / 255
        glow = blur_fast(a, 10, 2)
        f = f + a * 0.95 + glow * 0.5
        # scan line
        sy = int((lt * 700) % (H + 200)) - 100
        prof = np.exp(-((np.arange(H, dtype=np.float32) - sy) / 6) ** 2)[:, None, None]
        f = f + prof * STEEL * 0.05
        return f


# =================================================================== community card background
class SceneCommunity:
    def __init__(self):
        self.ind = SceneB(seed=31, dusk=False)
        self.snow = Snow(260, 61, size=(0.8, 2.0), speed=(30, 70), wind=-15)

    def render(self, t):
        f = self.ind.render(t + 3, pan_speed=-12, zoom0=1.1)
        f = f * 0.38 + GRAPHITE * 0.62
        return f


class SceneSoldier(SceneA):
    def __init__(self):
        super().__init__()
        self.fig, foot = figure_mask(460, 'stand', helmet=True)
        self.fig_xy = (int(W / 2 - foot[0]), int(1400 - foot[1]))
