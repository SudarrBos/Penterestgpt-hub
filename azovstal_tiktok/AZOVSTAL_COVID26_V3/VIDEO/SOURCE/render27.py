"""AZOVSTAL — COVID-26: ОСТАННЯ ЗИМА · video for the approved V3 voiceover.
Procedural cinematic motion graphics (an art prologue, NOT gameplay, no game UI).
FMT=169 -> 1920x1080 (letterboxed scope look, clean, no narration subtitles)
FMT=916 -> 1080x1920 (TikTok: narration subtitles burned in, safe zones respected)
usage: python3 render27.py still T [T ...] | python3 render27.py part K NPARTS | python3 render27.py full"""
import numpy as np, json, os, sys, subprocess, math
from PIL import Image, ImageDraw, ImageFont, ImageFilter
from scipy.ndimage import gaussian_filter
from scipy.io import wavfile

WD = "/tmp/claude-0/s/971302904775/scratchpad"
FMT = os.environ.get('FMT', '169')
FW, FH = (1920, 1080) if FMT == '169' else (1080, 1920)
w, h = FW // 2, FH // 2                # background render resolution (upscaled)
PORT = FMT == '916'
FPS = 24
OUT = f"{WD}/out27_{FMT}"; os.makedirs(OUT, exist_ok=True)
E = json.load(open(f"{WD}/ep13/timeline.json")); LS = E['lines']; DUR = E['dur']
def ls(i): return LS[i][0]
def le(i): return LS[i][1]
AZ = E['azovstal']

# ------------------------------------------------------------------ helpers
def cl(x, a=0.0, b=1.0): return max(a, min(b, x))
def ss(a, b, x): x = cl((x - a) / (b - a)); return x * x * (3 - 2 * x)
def eo(u): u = cl(u); return 1 - (1 - u) ** 3
def env(t, t0, t1, fi=0.6, fo=0.6): return ss(t0, t0 + fi, t) * (1 - ss(t1 - fo, t1, t))
def rgb(hx): return np.array([int(hx[i:i + 2], 16) for i in (1, 3, 5)], np.float32) / 255
YY, XX = np.mgrid[0:h, 0:w].astype(np.float32)
U, V = XX / w, YY / h                   # 0..1
S = min(w, h)                           # layout scale (bg res)
AR = w / h

def vnoise(W_, H_, scale, octaves=4, seed=0, persist=0.5):
    rng = np.random.default_rng(seed); out = np.zeros((H_, W_), np.float32); amp = 1.0; tot = 0
    for o in range(octaves):
        gw = max(2, int(W_ / scale * 2 ** o)) + 1; gh = max(2, int(H_ / scale * 2 ** o)) + 1
        g = rng.random((gh, gw)).astype(np.float32)
        im = Image.fromarray(g).resize((W_, H_), Image.BICUBIC)
        out += np.asarray(im) * amp; tot += amp; amp *= persist
    return out / tot
FOG = vnoise(2 * w, 2 * h, S * 0.6, 5, 1)
FOG2 = vnoise(2 * w, 2 * h, S * 0.25, 4, 2)
def fog(t, sx=0.01, sy=0.0, layer=FOG):
    ox = int((t * sx * w) % w); oy = int((t * sy * h) % h)
    return layer[oy:oy + h, ox:ox + w]

def snow(img, t, n=900, speed=0.06, size=1.0, seed=3, wind=0.02, bright=1.0):
    r = np.random.default_rng(seed)
    x0, y0, z = r.random(n), r.random(n), r.random(n) ** 2 * 0.8 + 0.2
    y = (y0 + t * speed * z) % 1.0
    x = (x0 + wind * t * z + 0.012 * np.sin(t * 0.7 + x0 * 30) * z) % 1.0
    xi = (x * (w - 2)).astype(int); yi = (y * (h - 2)).astype(int)
    lay = np.zeros((h, w), np.float32)
    np.add.at(lay, (yi, xi), z * bright)
    big = z > 0.75
    for dx, dy in ((1, 0), (0, 1), (1, 1)):
        np.add.at(lay, (yi[big] + dy, xi[big] + dx), z[big] * bright * 0.7)
    lay = gaussian_filter(lay, 0.6 * size)
    return img + lay[..., None] * 1.6

def skyline(seed=5, base=None, maxh=0.34, ruined=False, cell=1.0):
    base = base if base is not None else (0.86 if not PORT else 0.80)
    """building silhouette mask + per-window id map (bg res). portrait gets taller buildings."""
    r = np.random.default_rng(seed); m = np.zeros((h, w), np.float32); win = np.full((h, w), -1, np.int32)
    x = 0; k = 0; wins = []
    while x < w:
        bw = int(r.uniform(0.04, 0.11) * S * (1.4 if PORT else 1)); bh = r.uniform(0.12, maxh) * h * (0.75 if PORT else 1)
        top = int(base * h - bh); m[top:, x:x + bw] = 1
        if ruined and r.random() < 0.4:                  # broken tops
            for j in range(bw):
                cut = int(abs(np.sin(j * 0.3 + seed)) * r.uniform(0, 0.06) * h)
                m[top:top + cut, x + j:x + j + 1] = 0
        if r.random() < 0.25:                            # antenna
            m[top - int(0.05 * h):top, x + bw // 2:x + bw // 2 + 1] = 1
        cw, chh = max(2, int(0.007 * S * cell)), max(2, int(0.009 * S * cell))
        for yy in range(top + 6, int(base * h) - 4, chh * 2):
            for xx in range(x + 4, x + bw - 4, cw * 2):
                win[yy:yy + chh, xx:xx + cw] = k; wins.append((xx / w, yy / h)); k += 1
        x += bw + int(r.uniform(0, 0.012) * S)
    m[int(base * h):] = 1
    return m, win, np.array(wins), r.random(k)
SKY_A = skyline(5)
SKY_B = skyline(11, maxh=0.40)
SKY_C = skyline(23, maxh=0.30)
SKY_F = skyline(31, maxh=0.46, cell=0.7)          # far, hazy layer

def city(t, sky, warm=1.0, lit=0.55, cold=0.0, off_at=None, off_dur=1.2, glow=(1.0, 0.72, 0.4), skycol=None):
    m, win, wpos, wr = sky
    top = skycol if skycol is not None else (rgb('#0b0f18') * (1 - cold) + rgb('#0a1420') * cold)
    hor = rgb('#2a1c14') * warm + rgb('#14202c') * (1 - warm)
    img = top[None, None, :] * (1 - V[..., None]) + hor[None, None, :] * V[..., None] ** 1.5
    img = img + (fog(t, 0.004)[..., None] - 0.5) * 0.05
    # far layer in the haze
    fm, fwin, fwpos, fwr = SKY_F
    haze = top * 0.6 + hor * 0.4 + 0.025
    img = img * (1 - fm[..., None] * 0.85) + haze[None, None, :] * fm[..., None] * 0.85
    fval = np.where(fwin >= 0, (fwr < lit * 0.6)[np.maximum(fwin, 0)] * 0.35, 0)
    img = img + gaussian_filter(fval, 0.6)[..., None] * np.array(glow, np.float32) * 0.45
    on = (wr < lit * 0.62).astype(np.float32) * (0.45 + 0.55 * ((wr * 7.31) % 1))
    if off_at is not None:                               # lights go out in a sweep from right to left
        thr = off_at + (1 - wpos[:, 0]) * off_dur * 0.8 + wr * 0.25
        on = on * (t < thr)
    flick = 0.85 + 0.15 * np.sin(t * 3 + wr * 50)
    val = np.where(win >= 0, (on * flick)[np.maximum(win, 0)], 0)
    bld = rgb('#07080b') + (fog(0, 0, 0, FOG2)[..., None] - 0.5) * 0.02
    img = img * (1 - m[..., None]) + bld * m[..., None]
    tint = np.where(win >= 0, ((wr * 13.7) % 1)[np.maximum(win, 0)], 0)[..., None]
    gcol = np.array(glow, np.float32)[None, None, :]
    wl = val[..., None] * (gcol * (tint > 0.12) + np.array([0.55, 0.7, 1.0], np.float32) * (tint <= 0.12)) * 0.9
    img = img + wl
    img = img + (win >= 0)[..., None] * np.array([0.03, 0.036, 0.045]) * cold
    halo = gaussian_filter(val, 3.0)[..., None] * np.array(glow, np.float32) * 0.6
    return img + halo

def grade(img, lift=(0, 0, 0), gain=(1, 1, 1), sat=1.0):
    g = img.mean(-1, keepdims=True); img = g + (img - g) * sat
    return img * np.array(gain, np.float32) + np.array(lift, np.float32)

def radial(cx, cy, r): return np.exp(-(((U - cx) * AR) ** 2 + (V - cy) ** 2) / (r * r))

def text_img(s, size, font='oswald', weight='Bold', fill=(235, 238, 242), spacing=0, stroke=0):
    key = (s, size, font, weight, fill, spacing)
    if key in _TC: return _TC[key]
    if font == 'oswald':
        f = ImageFont.truetype(f"{WD}/fonts/Oswald.ttf", size); f.set_variation_by_name(weight)
    elif font == 'unb': f = ImageFont.truetype(f"{WD}/fonts2/u_cyrillic_800.ttf", size)
    elif font == 'unbl': f = ImageFont.truetype(f"{WD}/fonts2/Unbounded-800.ttf", size)
    else: f = ImageFont.truetype(f"/usr/share/fonts/opentype/inter/Inter-{weight}.otf", size)
    # letter-spaced draw
    chars = list(s); widths = [f.getlength(c) for c in chars]
    tw = int(sum(widths) + spacing * (len(chars) - 1)) + 8; asc, desc = f.getmetrics()
    im = Image.new('RGBA', (max(1, tw), asc + desc + 8), (0, 0, 0, 0)); d = ImageDraw.Draw(im); x = 4
    for c, cw in zip(chars, widths):
        d.text((x, 4), c, font=f, fill=fill + (255,)); x += cw + spacing
    _TC[key] = im; return im
_TC = {}

def paste(frame, im, cx, cy, op=1.0, scale=1.0, blur=0.0):
    """alpha-composite an RGBA PIL image onto an RGB PIL frame, centered at (cx, cy) in full-res px"""
    if op <= 0.003: return
    if scale != 1.0: im = im.resize((max(1, int(im.width * scale)), max(1, int(im.height * scale))), Image.BICUBIC)
    if blur > 0.4: im = im.filter(ImageFilter.GaussianBlur(blur))
    if op < 1.0:
        a = im.getchannel('A').point(lambda p: int(p * op)); im = im.copy(); im.putalpha(a)
    frame.alpha_composite(im, (int(cx - im.width / 2), int(cy - im.height / 2)))

# ------------------------------------------------------------------ assets
LOGO = Image.open(f"{WD}/assets/logo_rgba.png").convert('RGBA')
def virus_sprite(px, col=(200, 60, 60), seed=0):
    r = np.random.default_rng(seed); im = Image.new('RGBA', (px, px), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    c = px / 2; R = px * 0.28
    for k in range(18):
        a = k / 18 * 2 * math.pi + r.uniform(-0.1, 0.1); L_ = R * 1.45
        d.line([(c + math.cos(a) * R * 0.9, c + math.sin(a) * R * 0.9), (c + math.cos(a) * L_, c + math.sin(a) * L_)], fill=col + (200,), width=max(1, px // 40))
        d.ellipse([c + math.cos(a) * L_ - px * 0.03, c + math.sin(a) * L_ - px * 0.03, c + math.cos(a) * L_ + px * 0.03, c + math.sin(a) * L_ + px * 0.03], fill=col + (230,))
    d.ellipse([c - R, c - R, c + R, c + R], fill=tuple(int(v * 0.55) for v in col) + (235,), outline=col + (255,), width=max(1, px // 50))
    for k in range(9):
        a, rr = r.uniform(0, 6.28), r.uniform(0, R * 0.7)
        d.ellipse([c + math.cos(a) * rr - px * 0.02, c + math.sin(a) * rr - px * 0.02, c + math.cos(a) * rr + px * 0.02, c + math.sin(a) * rr + px * 0.02], fill=col + (160,))
    return np.asarray(im, np.float32) / 255
VIR = [virus_sprite(int(S * s), seed=k) for k, s in enumerate((0.42, 0.24, 0.16, 0.11, 0.30))]
VIR_R = [virus_sprite(int(S * s), col=(230, 40, 40), seed=k + 9) for k, s in enumerate((0.5, 0.26, 0.16))]
def blit(img, spr, cx, cy, op=1.0, blur=0.0, tint=None):
    a = spr
    if blur > 0.3: a = np.stack([gaussian_filter(a[..., c], blur) for c in range(4)], -1)
    sh, sw = a.shape[:2]; x0, y0 = int(cx * w - sw / 2), int(cy * h - sh / 2)
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(w, x0 + sw), min(h, y0 + sh)
    if xb <= xa or yb <= ya: return img
    s_ = a[ya - y0:yb - y0, xa - x0:xb - x0]; al = s_[..., 3:4] * op
    col = s_[..., :3] if tint is None else s_[..., :3] * np.array(tint, np.float32)
    img[ya:yb, xa:xb] = img[ya:yb, xa:xb] * (1 - al) + col * al
    return img

# fictional map of "Чорнорусь": procedural coastline (stylised, not a real map)
def make_map():
    th = np.arctan2(V - 0.52, (U - 0.5) * AR); rr = np.sqrt(((U - 0.5) * AR) ** 2 + (V - 0.52) ** 2)
    nz = vnoise(w, h, S * 0.18, 4, 7)
    R0 = 0.33 * (1 + 0.18 * np.sin(3 * th + 1) + 0.1 * np.sin(7 * th) ) * (0.85 if PORT else 1) + (nz - 0.5) * 0.08
    land = (rr < R0).astype(np.float32)
    edge = np.abs(gaussian_filter(land, 1.0) - 0.5) < 0.12
    contour = np.zeros_like(land)
    for k in range(1, 6):
        contour += (np.abs(rr - R0 * (1 - k * 0.12)) < 0.0018).astype(np.float32) * land
    grid = ((np.abs((U * 24) % 1 - 0.5) > 0.49) | (np.abs((V * 24 / AR) % 1 - 0.5) > 0.49)).astype(np.float32)
    return land, edge.astype(np.float32), contour, grid
MAP = make_map()
MARK = (0.56, 0.47)

def figure_mask(cx, cy, hgt, phase=0.0, walk=True, pack=True, hunch=0.0):
    """human silhouette in winter clothes (hood, jacket, backpack; no face), 4x supersampled.
    Proportions: head ~1/7.5 of height. hunch tilts the upper body forward (infected)."""
    H_ = hgt * h; SSx = 4; bw_, bh_ = int(H_ * 0.9) + 8, int(H_ * 1.08) + 8
    im = Image.new('L', (bw_ * SSx, bh_ * SSx), 0); d = ImageDraw.Draw(im)
    def P(x, y): return ((bw_ / 2 + x * H_) * SSx, (bh_ - 4 - y * H_) * SSx)
    def lim(p0, p1, wd):
        d.line([P(*p0), P(*p1)], fill=255, width=max(1, int(wd * H_ * SSx)))
        for q in (p0, p1):
            r = wd * H_ * SSx / 2; c_ = P(*q); d.ellipse([c_[0] - r, c_[1] - r, c_[0] + r, c_[1] + r], fill=255)
    s_ = math.sin(phase) if walk else 0.0; bob = abs(math.cos(phase)) * 0.01 if walk else 0.0
    hip = (0.0, 0.48 + bob)
    ang = hunch * 0.6                                     # forward tilt of the upper body (rad)
    def R(x, y):                                          # body-frame point (relative to hip) -> rotated
        return (hip[0] + x * math.cos(ang) + y * math.sin(ang), hip[1] - x * math.sin(ang) + y * math.cos(ang))
    # legs
    for sg in (1, -1):
        ph = s_ * sg if walk else 0.0
        st = 0.035 * sg if not walk else 0.0
        knee = (hip[0] + st + 0.10 * ph + hunch * 0.03, 0.26 + bob)
        foot = (hip[0] + st * 1.3 + 0.18 * ph, 0.025)
        lim((hip[0] + 0.03 * sg * (not walk), hip[1]), knee, 0.075); lim(knee, foot, 0.062)
        fb = P(foot[0] + 0.03, foot[1] - 0.005); r = 0.045 * H_ * SSx
        d.ellipse([fb[0] - r * 1.2, fb[1] - r * 0.7, fb[0] + r * 1.2, fb[1] + r * 0.5], fill=255)
    # torso: straight jacket, slightly wider at the shoulders
    d.polygon([P(*R(-0.105, 0.0)), P(*R(0.095, 0.0)), P(*R(0.11, 0.30)), P(*R(0.06, 0.335)), P(*R(-0.07, 0.335)), P(*R(-0.115, 0.30))], fill=255)
    if pack:
        q = [P(*R(-0.20, 0.06)), P(*R(-0.09, 0.06)), P(*R(-0.09, 0.30)), P(*R(-0.19, 0.29))]
        d.polygon(q, fill=255)
    # arms
    for sg in (1, -1):
        shp = R(0.0 + 0.02 * sg, 0.30)
        if walk: a_ = -s_ * sg * 0.7; elb = (shp[0] + 0.07 * a_, shp[1] - 0.16); hand = (elb[0] + 0.09 * a_ + 0.015, elb[1] - 0.14)
        elif hunch > 0.3: elb = R(0.07, 0.15); hand = (elb[0] + 0.07, elb[1] - 0.12 + 0.02 * sg)
        else: elb = R(0.02 * sg + 0.01, 0.15); hand = (elb[0] + 0.02, elb[1] - 0.14)
        lim(shp, elb, 0.058); lim(elb, hand, 0.05)
    # neck + hooded head
    nk = R(0.01, 0.34); hd = R(0.02 + hunch * 0.04, 0.42)
    lim(nk, hd, 0.06)
    c_ = P(*hd); rx, ry = 0.055 * H_ * SSx, 0.066 * H_ * SSx
    d.ellipse([c_[0] - rx, c_[1] - ry, c_[0] + rx, c_[1] + ry], fill=255)
    sm = im.resize((bw_, bh_), Image.LANCZOS)
    m = np.zeros((h, w), np.float32); a_ = np.asarray(sm, np.float32) / 255
    x0, y0 = int(cx * w - bw_ / 2), int(cy * h - bh_ + 4)
    xa, ya, xb, yb = max(0, x0), max(0, y0), min(w, x0 + bw_), min(h, y0 + bh_)
    if xb > xa and yb > ya: m[ya:yb, xa:xb] = a_[ya - y0:yb - y0, xa - x0:xb - x0]
    return m

# radio audio for the oscilloscope
def load_wav(p):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', p, '-af', 'aresample=48000', '-ac', '1', '-f', 'f32le', '-'], capture_output=True, check=True).stdout
    x = np.frombuffer(raw, np.float32); return x / (np.abs(x).max() + 1e-9)
RSC = load_wav(f"{WD}/tts25/r_scream.wav"); RDP = load_wav(f"{WD}/tts25/r_disp.wav")
RS = le('c06') + 0.15; SC_T = RS + 0.9; RD = le('c10') + 0.10; DP_T = RD + 0.5
SHOTS = []                                       # (time, strength) of gunfire, from the sound design
for tt0, n, g in ((1.65, 4, 0.9), (3.0, 2, 0.7), (5.4, 6, 1.0), (7.0, 3, 0.8), (8.9, 9, 1.0), (10.5, 4, 0.9), (12.1, 7, 0.9)):
    SHOTS += [(SC_T + tt0 + k * 0.095, g) for k in range(n)]
for tt0, n in ((2.4, 5), (6.1, 7), (9.4, 4), (12.6, 6)):
    SHOTS += [(SC_T + tt0 + k * 0.095, 0.45) for k in range(n)]
for tt0, n in ((ls('c06') + 0.5, 3), (le('c06') - 0.8, 5)):
    SHOTS += [(tt0 + k * 0.095, 0.3) for k in range(n)]
SHOT_T = np.array([s[0] for s in SHOTS]); SHOT_G = np.array([s[1] for s in SHOTS])
def muzzle(t):    # smoothed (non-strobing) glow envelope
    d = t - SHOT_T; m = (d > -0.02) & (d < 0.6)
    return float(np.sum(SHOT_G[m] * np.exp(-np.maximum(d[m], 0) / 0.18)) * 0.35)

# ------------------------------------------------------------------ scenes (each returns float RGB at bg res)
def sc_intro(t):
    k = (t - 0) / 10
    img = city(t, SKY_A, warm=1.0, lit=0.6)
    img = img * (0.75 + 0.25 * fog(t, 0.003)[..., None])
    return grade(img, gain=(1.08, 0.95, 0.82)) * (1 + 0.04 * k)

def sc_virus(t):
    u = (t - ls('a03') + 0.5)
    img = np.zeros((h, w, 3), np.float32) + rgb('#120a0a')
    img += (fog(t, 0.006, 0.003, FOG2)[..., None] - 0.4) * np.array([0.25, 0.06, 0.05])
    pos = ((0.62, 0.48, 0, 1.0), (0.25, 0.3, 1, 2.5), (0.82, 0.2, 2, 4.0), (0.15, 0.75, 3, 5.0), (0.4, 0.82, 4, 3.0), (0.9, 0.72, 2, 6.0))
    for k, (x, y, si, bl) in enumerate(pos):
        xx = x + 0.02 * math.sin(t * 0.3 + k); yy = y + 0.015 * math.cos(t * 0.25 + k * 2)
        img = blit(img, VIR[si], xx, yy, op=0.85 * ss(0, 2.0 + k * 0.4, u), blur=bl)
    return img * (0.9 + 0.1 * radial(0.6, 0.5, 0.5)[..., None])

def sc_spread(t):
    u = cl((t - ls('a06') + 0.3) / 3.2)
    img = np.zeros((h, w, 3), np.float32) + rgb('#0a0c10')
    land, edge, contour, grid = MAP
    img += grid[..., None] * 0.035
    r = np.random.default_rng(4); n = 600
    px, py = r.random(n), r.random(n); ox, oy = 0.5, 0.5
    dist = np.sqrt(((px - ox) * AR) ** 2 + (py - oy) ** 2)
    on = dist < u * 1.4 + 0.02
    lay = np.zeros((h, w), np.float32)
    np.add.at(lay, ((py[on] * (h - 1)).astype(int), (px[on] * (w - 1)).astype(int)), 1.0)
    lay = gaussian_filter(lay, 1.2) * 18 + gaussian_filter(lay, 6) * 25
    img += lay[..., None] * np.array([0.9, 0.18, 0.15])
    ring = np.exp(-((np.sqrt(((U - ox) * AR) ** 2 + (V - oy) ** 2) - u * 1.4) / 0.01) ** 2) * (1 - u)
    return img + ring[..., None] * np.array([0.5, 0.1, 0.08])

def sc_empty(t):
    # empty street in perspective, streetlights, fog
    img = np.zeros((h, w, 3), np.float32) + rgb('#0d0f13')
    hor = 0.5
    road = (V > hor) & (np.abs(U - 0.5) < (V - hor) * 1.4 + 0.004)
    img[road] = rgb('#16181c')
    lane = road & (np.abs(U - 0.5) < (V - hor) * 0.02 + 0.0015) & (((1 / (V - hor + 1e-3) + t * 2.0) % 1.2) < 0.5)
    img[lane] = rgb('#5a5a50')
    for k in range(7):
        z = ((k + t * 0.15) % 7) / 7; d = 0.05 + z ** 2 * 0.9
        for sgn in (-1, 1):
            x = 0.5 + sgn * d * 0.75; y = hor - d * 0.35
            img += radial(x, y, 0.03 + d * 0.06)[..., None] * np.array([1.0, 0.75, 0.45]) * 0.5
            cone = np.exp(-(((U - x) * AR / (0.02 + (V - y) * 0.6 + 1e-3)) ** 2)) * (V > y) * np.exp(-(V - y) * 3)
            img += cone[..., None] * np.array([0.6, 0.45, 0.28]) * 0.25
    img = img * 0.85 + (fog(t, 0.01)[..., None] - 0.3) * 0.12
    return grade(img, sat=0.7)

def sc_candles(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#07070a')
    r = np.random.default_rng(8); n = 160
    x, y = r.random(n), 0.55 + r.random(n) ** 1.5 * 0.45
    lay = np.zeros((h, w), np.float32)
    fl = 0.7 + 0.3 * np.sin(t * 9 + r.random(n) * 40) * np.sin(t * 5.3 + r.random(n) * 20)
    np.add.at(lay, ((y * (h - 1)).astype(int), (x * (w - 1)).astype(int)), fl * (y - 0.45))
    lay = gaussian_filter(lay, 1.0) * 14 + gaussian_filter(lay, 8) * 90
    return img + lay[..., None] * np.array([1.0, 0.62, 0.3]) + (fog(t, 0.005)[..., None] - 0.4) * 0.05

def sc_dawn(t):
    u = cl((t - ls('a09') + 0.5) / 9)
    sky = rgb('#1b2235') * (1 - u) + rgb('#c98a5a') * u
    img = city(t, SKY_C, warm=1.0, lit=0.25 + 0.5 * u, skycol=sky * 0.5)
    sun = radial(0.5, 0.74 - 0.08 * u, 0.25 + 0.1 * u)[..., None] * np.array([1.0, 0.7, 0.4]) * (0.3 + 0.7 * u)
    return grade(img + sun * (1 - SKY_C[0][..., None]) * 0.9, gain=(1.05, 0.98, 0.9))

def sc_years(t):
    u = cl((t - ls('a11')) / 7)
    img = city(t, SKY_C, warm=0.8, lit=0.5)
    img = grade(img, sat=1 - 0.8 * u, gain=(1.0 - 0.3 * u,) * 3)
    return img

def sc_glitch(t):
    u = cl((t - ls('a14')) / 4.5)
    img = city(t, SKY_C, warm=0.5, lit=0.5 * (1 - u), cold=u)
    img = grade(img, sat=0.3, gain=(0.9 - 0.6 * u,) * 3)
    if 0.15 < u < 0.95:
        k = int(t * 24) % 7
        if k in (0, 3):
            sh = int(np.random.default_rng(int(t * 24)).integers(-8, 8)); img = np.roll(img, sh, axis=1)
            img[..., 0] = np.roll(img[..., 0], 3, axis=1)
    return img

def sc_map(t):
    u = t - ls('b02') + 0.3
    land, edge, contour, grid = MAP
    img = np.zeros((h, w, 3), np.float32) + rgb('#06101a')
    img += grid[..., None] * 0.04 * np.array([0.4, 0.8, 1.0])
    a = ss(0, 2.0, u)
    img += land[..., None] * np.array([0.04, 0.09, 0.12]) * a
    img += contour[..., None] * np.array([0.15, 0.35, 0.45]) * a
    img += edge[..., None] * np.array([0.35, 0.7, 0.85]) * a
    mx, my = MARK; pu = (t * 0.8) % 1
    ring = np.exp(-((np.sqrt(((U - mx) * AR) ** 2 + (V - my) ** 2) - pu * 0.12) / 0.004) ** 2) * (1 - pu)
    b = ss(ls('b03') + 1.5, ls('b03') + 2.5, t)
    img += (ring[..., None] * 0.8 + radial(mx, my, 0.012)[..., None]) * np.array([1.0, 0.2, 0.15]) * b
    img = img + (fog(t, 0.006)[..., None] - 0.5) * 0.04
    return img

def sc_lab(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#060a10')
    img += (V[..., None] ** 2) * np.array([0.05, 0.08, 0.1])
    gnd = 0.72
    im = Image.new('L', (w, h), 0); d = ImageDraw.Draw(im)
    blocks = ((0.18, 0.30, 0.17), (0.30, 0.55, 0.26), (0.55, 0.66, 0.2), (0.66, 0.86, 0.13))
    for x0, x1, hh in blocks: d.rectangle([x0 * w, (gnd - hh) * h, x1 * w, gnd * h], fill=255)
    d.rectangle([0.47 * w, (gnd - 0.4) * h, 0.49 * w, (gnd - 0.26) * h], fill=255)                     # chimney
    d.rectangle([0, gnd * h, w, h], fill=255)
    bm = np.asarray(im, np.float32) / 255
    fence = ((V > gnd - 0.05) & (V < gnd) & ((((U * 90) % 1) < 0.12) | (np.abs(V - (gnd - 0.045)) < 0.002))).astype(np.float32)
    img = img * (1 - bm[..., None]) + rgb('#030405') * bm[..., None]
    img = img * (1 - fence[..., None] * 0.9)
    for x in (0.12, 0.92):                                 # floodlight cones
        cone = np.exp(-(((U - x) * AR / (0.01 + (gnd - 0.25 - V).clip(0) * 0.0 + (V - (gnd - 0.25)).clip(0) * 0.5)) ** 2)) * (V > gnd - 0.25) * (V < gnd)
        img += cone[..., None] * np.array([0.5, 0.6, 0.65]) * 0.35 * fog(t, 0.02, 0, FOG2)[..., None]
        img += radial(x, gnd - 0.25, 0.012)[..., None] * 0.8
    bx, by = 0.40, gnd - 0.27; ang = t * 2.4                         # rotating red beacon
    beam = np.exp(-((np.arctan2(V - by, (U - bx) * AR) - (ang % (2 * math.pi) - math.pi)) / 0.12) ** 2)
    img += (radial(bx, by, 0.02)[..., None] * (0.6 + 0.4 * math.cos(ang) ** 2) + beam[..., None] * 0.12 * (1 - bm[..., None])) * np.array([1.0, 0.1, 0.08])
    img += (fog(t, 0.015)[..., None] - 0.45) * np.array([0.05, 0.07, 0.09])
    return img

def sc_graph(t):
    u = cl((t - ls('b06') + 0.3) / 3.6)
    img = np.zeros((h, w, 3), np.float32) + rgb('#070b10')
    land, edge, contour, grid = MAP
    img += grid[..., None] * 0.035 * np.array([0.5, 0.8, 1.0])
    x = np.linspace(0, 1, w); yv = 0.85 - 0.7 * (np.exp(4 * x) - 1) / (np.exp(4) - 1)
    for k, (off, g) in enumerate(((0, 1.0), (0.03, 0.4), (-0.03, 0.4))):
        cy = ((yv + off * x) * (h - 1)).astype(int)
        lay = np.zeros((h, w), np.float32); vis = x < u
        lay[np.clip(cy[vis], 0, h - 1), np.arange(w)[vis]] = g
        lay = gaussian_filter(lay, 1.0) * 4 + gaussian_filter(lay, 6) * 12
        img += lay[..., None] * np.array([1.0, 0.25, 0.2])
    return img

def sc_micro2(t):
    u = t - ls('b07')
    img = np.zeros((h, w, 3), np.float32) + rgb('#0d0505')
    img += (fog(t, 0.01, 0.004, FOG2)[..., None] - 0.4) * np.array([0.3, 0.05, 0.04])
    for k, (x, y, si, bl) in enumerate(((0.5, 0.5, 0, 0.0), (0.2, 0.25, 1, 3.0), (0.82, 0.7, 2, 5.0))):
        sc = 1.0 + 0.04 * math.sin(t * 5 + k)
        img = blit(img, VIR_R[si], x + 0.01 * math.sin(t * 2 + k), y, op=0.9, blur=bl)
    return img * (0.85 + 0.25 * math.sin(t * 3.1) ** 2)

def sc_c26(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#080303')
    img += radial(0.5, 0.5, 0.45)[..., None] * np.array([0.25, 0.02, 0.02]) * (0.8 + 0.2 * math.sin(t * 4))
    return img + (fog(t, 0.01)[..., None] - 0.4) * np.array([0.15, 0.02, 0.02])

def sc_figures(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#08090c')
    img += radial(0.5, 0.35, 0.6)[..., None] * np.array([0.12, 0.03, 0.03])
    for k, (x, y, s, ph) in enumerate(((0.28, 0.86, 0.42, 0.0), (0.55, 0.82, 0.34, 1.3), (0.76, 0.88, 0.46, 2.1), (0.42, 0.8, 0.26, 0.7))):
        jit = 0.004 * math.sin(t * (9 + k * 2)) * (1 if k == 2 and int(t * 2) % 3 == 0 else 0.2)
        m = figure_mask(x + jit + 0.01 * math.sin(t * 0.3 + k), y, s, walk=False, pack=False, hunch=0.6 + 0.3 * (k % 2))
        img += radial(x, y - s * 0.6, s * 0.7)[..., None] * np.array([0.10, 0.03, 0.03])
        img = img * (1 - m[..., None] * 0.95)
    f = fog(t, 0.02)[..., None]
    return img * (0.85 + 0.15 * f) + (f - 0.3) * np.array([0.14, 0.09, 0.09])

def sc_dissolve(t):
    u = cl((t - ls('b11')) / 3.2)
    img = np.zeros((h, w, 3), np.float32) + rgb('#07080a')
    m = figure_mask(0.5, 0.9, 0.55, walk=False, pack=False)
    r = np.random.default_rng(2); thr = vnoise(w, h, S * 0.05, 3, 9)
    keep = (thr > u * 1.1).astype(np.float32)
    img = img + radial(0.5, 0.5, 0.5)[..., None] * 0.05
    img = img * (1 - (m * keep)[..., None] * 0.92)
    edge = m * (np.abs(thr - u * 1.1) < 0.03)
    up = np.roll(gaussian_filter(edge, 1.5), -int(u * 20), axis=0)
    return img + up[..., None] * np.array([0.8, 0.3, 0.2]) * 0.9

def sc_border(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#08090c')
    gnd = 0.75
    img[V > gnd] = rgb('#111215')
    u = ss(ls('c01'), ls('c01') + 1.6, t)                          # barrier arm lowering
    ang = (1 - u) * 1.2
    im = Image.new('RGB', (w, h), (0, 0, 0)); d = ImageDraw.Draw(im)
    px, py = 0.25 * w, (gnd - 0.18) * h; L_ = 0.62 * w
    ex, ey = px + math.cos(-ang) * L_, py + math.sin(-ang) * L_
    for k in range(10):
        a0, a1 = k / 10, (k + 1) / 10
        d.line([(px + (ex - px) * a0, py + (ey - py) * a0), (px + (ex - px) * a1, py + (ey - py) * a1)], fill=(200, 30, 30) if k % 2 == 0 else (210, 210, 210), width=max(3, int(0.014 * S)))
    d.rectangle([px - 0.02 * w, py, px + 0.02 * w, gnd * h], fill=(20, 20, 22))
    bar = np.asarray(im, np.float32) / 255
    img = np.maximum(img, bar * 0.85)
    bl = (0.5 + 0.5 * math.sin(t * 6)) ** 4
    img += radial(0.25, gnd - 0.2, 0.02)[..., None] * np.array([1, 0.1, 0.05]) * bl
    img += radial(0.25, gnd - 0.1, 0.35)[..., None] * np.array([0.25, 0.02, 0.02]) * bl * 0.5
    return img + (fog(t, 0.01)[..., None] - 0.35) * 0.08

def sc_evac(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#07080b')
    hor = 0.55
    img += (V[..., None] > hor) * rgb('#0e0f12')
    lay_w = np.zeros((h, w), np.float32); lay_r = np.zeros((h, w), np.float32)
    r = np.random.default_rng(6); n = 90
    for k in range(n):
        lane = r.uniform(-0.6, 0.6); sp = r.uniform(0.05, 0.12); ph = r.random()
        z = (ph + t * sp) % 1.0                       # cars driving away (towards horizon)
        yy = hor + (1 - z) ** 2 * (1 - hor) * 0.98; xx = 0.5 + lane * (yy - hor) * 1.3
        if 0 < yy < 1:
            yi, xi = int(yy * (h - 1)), int(xx * (w - 1))
            if 0 <= xi < w - 3:
                lay_r[yi, xi] += 1; lay_r[yi, min(w - 1, xi + max(1, int((yy - hor) * 12)))] += 1
    lay_r = gaussian_filter(lay_r, 0.7) * 4 + gaussian_filter(lay_r, 3) * 8
    img += lay_r[..., None] * np.array([1.0, 0.12, 0.08])
    img = city(t, SKY_A, warm=0.6, lit=0.35) * (V[..., None] < hor + 0.02) * 0.6 + img * (V[..., None] >= hor + 0.02)
    return img + (fog(t, 0.012)[..., None] - 0.35) * 0.08

def sc_hospital(t):
    img = np.zeros((h, w, 3), np.float32)
    du = np.abs(U - 0.5) * AR; dv = np.abs(V - 0.5)
    depth = np.maximum(du / 0.9, dv / 0.5)                         # corridor box
    img += (0.06 + 0.16 * depth[..., None] ** 1.5) * np.array([0.55, 0.75, 0.7])
    edges = (np.abs(du / 0.9 - dv / 0.5) < 0.006) * 0.12
    img += edges[..., None] * np.array([0.6, 0.8, 0.75])
    for k in range(6):
        z = ((k - t * 0.4) % 6) / 6; s = 0.06 + z ** 1.8 * 0.9
        ly = 0.5 - s * 0.5
        on = 1.0 if (k == 3 and np.random.default_rng(int(t * 10)).random() < 0.5) is False else 0.15
        img += (np.exp(-((V - ly) / (0.004 + s * 0.01)) ** 2) * (np.abs(U - 0.5) * AR < s * 0.25))[..., None] * np.array([0.8, 1.0, 0.95]) * 0.6 * on
    cx, cy = 0.5, 0.42; cs = 0.03                                    # red cross sign at the far end
    cross = ((np.abs(U - cx) * AR < cs) & (np.abs(V - cy) < cs * 0.33)) | ((np.abs(U - cx) * AR < cs * 0.33) & (np.abs(V - cy) < cs))
    img += cross[..., None] * np.array([0.7, 0.05, 0.05]) * (0.6 + 0.4 * math.sin(t * 2) ** 2)
    return grade(img, sat=0.6) * 0.9

def sc_tv(t):
    r = np.random.default_rng(int(t * FPS))
    st = r.random((h // 2, w // 2)).astype(np.float32)
    st = np.asarray(Image.fromarray(st).resize((w, h), Image.NEAREST))
    img = np.zeros((h, w, 3), np.float32) + rgb('#0a0c10')
    bx, by = (0.18, 0.18) if not PORT else (0.08, 0.3)
    scr = (np.abs(U - 0.5) < 0.5 - bx) & (np.abs(V - 0.45) < 0.5 - by)
    img[scr] = rgb('#101a2a')
    img += (scr * st * 0.25)[..., None]
    img += scr[..., None] * ((np.sin(V * h * 1.6) * 0.5 + 0.5) * 0.04)[..., None]
    return img

def sc_chaos(t):
    img = city(t, SKY_A, warm=0.3, lit=0.3, cold=0.6)
    a = 0.5 + 0.5 * math.sin(t * 5); b = 1 - a
    img += radial(0.3, 0.75, 0.35)[..., None] * np.array([0.5, 0.02, 0.02]) * a * 0.4
    img += radial(0.72, 0.75, 0.35)[..., None] * np.array([0.02, 0.08, 0.5]) * b * 0.4
    img += muzzle(t) * radial(0.6, 0.7, 0.4)[..., None] * np.array([1.0, 0.6, 0.3]) * 0.5
    sm = fog(t, 0.03, -0.01, FOG2)[..., None]
    return img * (0.8 + 0.2 * sm) + (sm - 0.5) * 0.05

def scope(sig, t0, t, col, span=0.06, amp=0.18, y=0.5):
    n = int(span * 48000); i = int((t - t0) * 48000)
    seg = np.zeros(n, np.float32)
    if 0 <= i < len(sig): seg[:min(n, len(sig) - i)] = sig[i:i + n]
    x = np.linspace(0, len(seg) - 1, w).astype(int); yv = y - seg[x] * amp
    lay = np.zeros((h, w), np.float32)
    lay[np.clip((yv * (h - 1)).astype(int), 0, h - 1), np.arange(w)] = 1
    lay = gaussian_filter(lay, 0.8) * 3 + gaussian_filter(lay, 4) * 8
    return lay[..., None] * np.array(col, np.float32)

def sc_radio(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#040506')
    gl = muzzle(t)
    img += gl * radial(0.5, 0.65, 0.6)[..., None] * np.array([1.0, 0.55, 0.25]) * 0.55
    img += (fog(t, 0.03, -0.01, FOG2)[..., None] - 0.4) * (0.05 + gl * 0.2) * np.array([1, 0.8, 0.6])
    grid = ((((U * 20) % 1) < 0.02) | (((V * 20 / AR) % 1) < 0.02)) * 0.03
    img += grid[..., None] * np.array([0.3, 1.0, 0.5])
    img += scope(RSC, SC_T, t, (0.35, 1.0, 0.45), amp=0.22)
    return img

def sc_resist(t):
    img = city(t, SKY_A, warm=0.2, lit=0.3, cold=0.8)
    for k, (x, sp) in enumerate(((0.25, 0.6), (0.7, -0.45), (0.5, 0.33))):
        a = math.sin(t * sp + k) * 0.5
        dx = U - x; dy = 0.72 - V
        beam = np.exp(-((np.arctan2(dx * AR, dy) - a) / 0.03) ** 2) * (dy > 0)
        img += beam[..., None] * np.array([0.6, 0.65, 0.7]) * 0.12 * (1 - SKY_A[0][..., None])
    return img

def sc_phone(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#050608')
    pw, ph = (0.16, 0.56) if not PORT else (0.36, 0.5)
    body = (np.abs(U - 0.5) * AR < pw * AR / 2 * (1 if PORT else 1)) & (np.abs(V - 0.5) < ph / 2)
    scr = (np.abs(U - 0.5) * AR < pw * AR / 2 * 0.88) & (np.abs(V - 0.5) < ph / 2 * 0.9)
    img[body] = rgb('#15171b')
    u = ss(ls('c08') + 0.6, ls('c08') + 2.0, t)
    img[scr] = rgb('#1b2a3a') * (1 - u * 0.75)
    img += radial(0.5, 0.5, 0.35)[..., None] * np.array([0.1, 0.15, 0.22]) * (1 - u * 0.8)
    return img

def sc_lightsout(t):
    img = city(t, SKY_A, warm=0.4, lit=0.6, cold=0.5, off_at=ls('c09') + 0.15, off_dur=1.0)
    return img * (1 - 0.6 * ss(ls('c09') + 0.6, le('c10') + 1, t))

def sc_dial(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#050505')
    y = 0.5; band = np.abs(V - y) < 0.09
    img[band] = rgb('#120e08')
    ticks = band & (((U * 60) % 1) < 0.06) & (np.abs(V - y) < 0.03 + 0.03 * ((((U * 12) % 1) < 0.06)))
    img[ticks] = rgb('#8a7a55')
    nx = 0.15 + 0.7 * (0.5 + 0.5 * math.sin((t - ls('c10')) * 0.45))
    needle = (np.abs(U - nx) * AR < 0.002) & band
    img[needle] = rgb('#d03a2a')
    img += radial(nx, y, 0.1)[..., None] * np.array([0.25, 0.12, 0.05]) * 0.6
    if t > RD - 0.3:                                             # the dispatcher: a weak trace on the same screen
        img += scope(RDP, DP_T, t, (1.0, 0.7, 0.35), amp=0.06, y=0.66 if not PORT else 0.36) * 0.6 * ss(RD - 0.3, RD + 0.5, t)
    return img * (1 - ss(le('c11') - 1.5, le('c11') + 1.0, t) * 0.85)

def sc_void(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#030303')
    r = np.random.default_rng(12); n = 60
    y = (r.random(n) - t * 0.01 * r.random(n)) % 1; x = r.random(n) + 0.01 * np.sin(t + r.random(n) * 9)
    lay = np.zeros((h, w), np.float32)
    np.add.at(lay, ((y * (h - 1)).astype(int), (np.clip(x, 0, 0.999) * (w - 1)).astype(int)), r.random(n))
    return img + gaussian_filter(lay, 1.0)[..., None] * np.array([1, 0.4, 0.15]) * 2.5

def winter_base(t, sky=SKY_B, lit=0.0):
    img = city(t, sky, warm=0.0, lit=lit, cold=1.0, glow=(0.9, 0.8, 0.6), skycol=rgb('#1a2533'))
    img = img + (1 - sky[0][..., None]) * V[..., None] * np.array([0.12, 0.15, 0.19])
    img = img * (1 - sky[0][..., None] * 0.0) + sky[0][..., None] * np.array([0.05, 0.06, 0.08])
    gnd = V > (0.86 if not PORT else 0.80) + 0.004
    img[gnd] = img[gnd] * 0.3 + np.array([0.33, 0.37, 0.42]) * 0.7            # snow on the ground
    f = fog(t, 0.01)[..., None]
    return img * 0.9 + (f - 0.3) * np.array([0.12, 0.14, 0.17])

def sc_wcity(t):
    img = winter_base(t)
    img = snow(img, t, n=1400, speed=0.05, wind=0.015)
    return grade(img, sat=0.55, gain=(0.92, 0.98, 1.08))

def sc_apart(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#07080a')
    wx0, wx1, wy0, wy1 = (0.32, 0.68, 0.15, 0.62) if not PORT else (0.18, 0.82, 0.22, 0.58)
    winr = (U > wx0) & (U < wx1) & (V > wy0) & (V < wy1)
    outside = winter_base(t, SKY_C) * 0.9
    outside = snow(outside, t, n=1000, speed=0.05)
    img[winr] = outside[winr]
    mull = winr & ((np.abs(U - (wx0 + wx1) / 2) < 0.004) | (np.abs(V - (wy0 + wy1) / 2) < 0.004))
    img[mull] = rgb('#050506')
    img += radial((wx0 + wx1) / 2, 0.7, 0.4)[..., None] * np.array([0.1, 0.12, 0.15]) * 0.6
    sill = (V > wy1) & (V < wy1 + 0.03) & (U > wx0 - 0.05) & (U < wx1 + 0.05)
    img[sill] = rgb('#1a1c20')
    for k, (fx, fw_, fh_) in enumerate(((wx0 + 0.04, 0.06, 0.09), (wx0 + 0.13, 0.045, 0.07), (wx1 - 0.1, 0.055, 0.08))):   # photo frames (backs lit by window)
        fr = (U > fx) & (U < fx + fw_ / AR * 1.0) & (V > wy1 - fh_) & (V < wy1)
        img[fr] = rgb('#2a2620')
        inner = (U > fx + 0.005) & (U < fx + fw_ / AR - 0.005) & (V > wy1 - fh_ + 0.008) & (V < wy1 - 0.006)
        img[inner] = rgb('#4a4236') * 0.8
    return grade(img, sat=0.6)

def sc_board(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#0b0c0d')
    bx0, bx1, by0, by1 = (0.12, 0.88, 0.16, 0.74) if not PORT else (0.06, 0.94, 0.25, 0.62)
    b = (U > bx0) & (U < bx1) & (V > by0) & (V < by1)
    base = rgb('#16241d') + (fog(0, 0, 0, FOG2)[..., None] - 0.5) * 0.04
    img = np.where(b[..., None], base, img)
    fr = ((U > bx0 - 0.012) & (U < bx1 + 0.012) & (V > by0 - 0.02) & (V < by1 + 0.02)) & ~b
    img[fr] = rgb('#2b2218')
    img += radial(0.75, 0.2, 0.5)[..., None] * np.array([0.12, 0.13, 0.15])
    return grade(img, sat=0.7)

def sc_table(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#060607')
    top = 0.62
    img[V > top] = rgb('#151310')
    ray = np.exp(-((U - 0.75 + (V - 0.1) * 0.6) / 0.12) ** 2) * (V < top + 0.2)
    dust = fog(t, 0.003, -0.004, FOG2)
    img += (ray * (0.5 + dust))[..., None] * np.array([0.25, 0.27, 0.3]) * 1.3 + rgb('#141518')
    im = Image.new('L', (w, h), 0); d = ImageDraw.Draw(im); yb = top * h
    d.rectangle([0.30 * w, yb - 0.10 * h, 0.36 * w, yb], fill=255); d.ellipse([0.355 * w, yb - 0.085 * h, 0.385 * w, yb - 0.04 * h], outline=255, width=3)   # mug
    d.rectangle([0.46 * w, yb - 0.02 * h, 0.62 * w, yb], fill=255)                                                                                       # book
    d.ellipse([0.66 * w, yb - 0.025 * h, 0.70 * w, yb], fill=255); d.line([(0.70 * w, yb - 0.012 * h), (0.74 * w, yb - 0.012 * h)], fill=255, width=2)   # keys
    d.rectangle([0.20 * w, yb - 0.22 * h, 0.23 * w, yb], fill=255); d.polygon([(0.17 * w, yb - 0.22 * h), (0.26 * w, yb - 0.22 * h), (0.24 * w, yb - 0.30 * h), (0.19 * w, yb - 0.30 * h)], fill=255)  # lamp
    m = np.asarray(im, np.float32)[..., None] / 255
    edge_ = np.clip(m - np.roll(m, 2, axis=1), 0, 1)
    img = img * (1 - m) + m * rgb('#030303') + edge_ * ray[..., None] * 0.6
    return grade(img, sat=0.5)

def pine(d, x, base, th, rr):
    tiers = 5; bw0 = th * 0.36
    for k in range(tiers):
        yb_ = base - th * (k / tiers) * 0.85; yt = yb_ - th * 0.34; bw = bw0 * (1 - k / tiers * 0.75)
        pts = [(x, yt)]
        for j in range(7):                      # jagged branch tips on both sides
            u = (j + 1) / 7; pts.append((x + bw * u * (1 if j % 2 == 0 else 0.82), yt + (yb_ - yt) * u))
        pts += [(x - p[0] + x, p[1]) for p in reversed(pts[1:])]
        d.polygon(pts, fill=255)
    d.rectangle([x - th * 0.02, base - th * 0.08, x + th * 0.02, base], fill=255)
def forest_layers():
    out = []
    gb = 0.86 if not PORT else 0.82
    for k, (n, base, hh, col, bl) in enumerate(((30, gb - 0.12, 0.20, '#26313d', 1.5), (20, gb - 0.05, 0.30, '#141b23', 0.8), (10, gb + 0.04, 0.55, '#06080b', 0.0))):
        r = np.random.default_rng(40 + k); SSx = 2; im = Image.new('L', (w * 2 * SSx, h * SSx), 0); d = ImageDraw.Draw(im)
        for j in range(n * 2):
            pine(d, r.uniform(0, 2 * w) * SSx, base * h * SSx, r.uniform(0.7, 1.25) * hh * h * SSx, r)
        d.rectangle([0, base * h * SSx, 2 * w * SSx, h * SSx], fill=255)
        im = im.resize((w * 2, h), Image.LANCZOS)
        if bl: im = im.filter(ImageFilter.GaussianBlur(bl))
        out.append((np.asarray(im, np.float32) / 255, rgb(col), 0.004 * (k + 1)))
    return out
FOREST = forest_layers()
def forest(t, fig=None):
    img = np.zeros((h, w, 3), np.float32) + rgb('#1d2733') * (1 - V[..., None] * 0.4)
    for m, col, sp in FOREST:
        ox = int((t * sp * w) % w); mm = m[:, ox:ox + w]
        img = img * (1 - mm[..., None]) + col * mm[..., None]
        img += (fog(t, 0.01)[..., None] - 0.35) * 0.06
    gb = 0.86 if not PORT else 0.82
    sn = V > gb + 0.04
    img[sn] = img[sn] * 0.3 + np.array([0.36, 0.40, 0.46]) * 0.7 * (1 - (V[sn] - gb) * 0.6)[..., None]
    if fig is not None: img = img * (1 - fig[..., None] * 0.95)
    img = snow(img, t, n=1600, speed=0.055, wind=0.02)
    return grade(img, sat=0.6, gain=(0.92, 0.98, 1.06))

def sc_forest(t):
    fig = None
    if t > ls('d11') - 0.5:
        a = ss(ls('d11') - 0.5, ls('d11') + 1, t)
        fig = (figure_mask(0.47, 0.84, 0.05, t * 4) + figure_mask(0.53, 0.845, 0.045, t * 4 + 1)) * a
    return forest(t, fig)

def sc_survivor(t):
    img = winter_base(t, SKY_B) * 0.8
    u = t - ls('e01')
    x = 0.25 + u * 0.012
    fig = figure_mask(x, 0.86 if not PORT else 0.80, 0.3 if not PORT else 0.22, u * 3.2)
    img += np.exp(-((V - 0.78) / 0.09) ** 2)[..., None] * np.array([0.10, 0.12, 0.15])
    img = img * (1 - fig[..., None] * 0.95)
    img = snow(img, t, n=1600, speed=0.06, wind=0.03)
    return grade(img, sat=0.5, gain=(0.9, 0.97, 1.07))

def sc_meet(t):
    img = winter_base(t, SKY_C) * 0.75
    gy = 0.86 if not PORT else 0.80
    img += np.exp(-((V - gy + 0.08) / 0.09) ** 2)[..., None] * np.array([0.10, 0.12, 0.15])
    f1 = figure_mask(0.3 if not PORT else 0.28, gy, 0.27 if not PORT else 0.2, 0, walk=False)
    f2 = figure_mask(0.7 if not PORT else 0.72, gy, 0.26 if not PORT else 0.19, 0, walk=False, pack=False)
    img = img * (1 - (f1 + f2)[..., None] * 0.95)
    img = snow(img, t, n=1200, speed=0.05)
    return grade(img, sat=0.45)

def sc_fire(t):
    img = forest(t) * 0.45
    fl = 0.8 + 0.2 * math.sin(t * 11) * math.sin(t * 7.3) + 0.1 * math.sin(t * 23)
    fx, fy = 0.5, (0.86 if not PORT else 0.82)
    img += radial(fx, fy, 0.45)[..., None] * np.array([1.0, 0.5, 0.2]) * 0.35 * fl
    img += radial(fx, fy, 0.05)[..., None] * np.array([1.0, 0.7, 0.35]) * 1.2 * fl
    for k, x in enumerate((0.38, 0.62)):
        m = figure_mask(x, fy + 0.02, 0.2 if not PORT else 0.15, 0, walk=False, pack=k == 0)
        img = img * (1 - m[..., None] * 0.9)
    r = np.random.default_rng(int(t * 3)); lay = np.zeros((h, w), np.float32)                # sparks
    rr = np.random.default_rng(77); n = 50; ph = rr.random(n)
    yy = fy - ((t * 0.12 + ph) % 1) * 0.5; xx = fx + 0.03 * np.sin(t * 2 + ph * 20) * ((t * 0.12 + ph) % 1) * 3
    np.add.at(lay, ((yy * (h - 1)).astype(int).clip(0, h - 1), (xx * (w - 1)).astype(int).clip(0, w - 1)), 1 - (t * 0.12 + ph) % 1)
    return img + gaussian_filter(lay, 0.8)[..., None] * np.array([1, 0.55, 0.2]) * 3

def sc_black(t): return np.zeros((h, w, 3), np.float32)

def sc_logo(t):
    img = np.zeros((h, w, 3), np.float32) + rgb('#050608')
    img += radial(0.5, 0.45, 0.6)[..., None] * np.array([0.08, 0.09, 0.11]) * ss(AZ - 0.2, AZ + 2, t)
    img = snow(img, t, n=900, speed=0.04, bright=0.8)
    return img

# montage for the build ("Минуле вже не повернути ... виживання")
def sc_montage(t):
    seq = (sc_wcity, sc_forest, sc_survivor, sc_fire, sc_meet)
    k = int((t - ls('e11')) / 1.9) % len(seq)
    img = seq[k](t)
    z = 1 + ((t - ls('e11')) % 1.9) * 0.03
    if z > 1.001:
        pil = Image.fromarray(np.clip(img * 255, 0, 255).astype(np.uint8))
        cw, ch = int(w / z), int(h / z)
        pil = pil.crop(((w - cw) // 2, (h - ch) // 2, (w - cw) // 2 + cw, (h - ch) // 2 + ch)).resize((w, h), Image.BILINEAR)
        img = np.asarray(pil, np.float32) / 255
    return img

SC = [
 (sc_intro, -1, ls('a03') - 0.2), (sc_virus, ls('a03') - 0.2, ls('a06') - 0.1), (sc_spread, ls('a06') - 0.1, ls('a07') - 0.1),
 (sc_empty, ls('a07') - 0.1, ls('a08') - 0.2), (sc_candles, ls('a08') - 0.2, ls('a09') - 0.1), (sc_dawn, ls('a09') - 0.1, ls('a11') - 0.2),
 (sc_years, ls('a11') - 0.2, ls('a14') - 0.3), (sc_glitch, ls('a14') - 0.3, le('a14') + 1.3), (sc_black, le('a14') + 1.3, ls('b01') - 0.4),
 (sc_map, ls('b01') - 0.4, le('b03') + 0.3), (sc_lab, le('b03') + 0.3, ls('b06') - 0.2), (sc_graph, ls('b06') - 0.2, ls('b07') - 0.1),
 (sc_micro2, ls('b07') - 0.1, ls('b08') - 0.1), (sc_c26, ls('b08') - 0.1, ls('b09') - 0.2), (sc_figures, ls('b09') - 0.2, ls('b11') - 0.2),
 (sc_dissolve, ls('b11') - 0.2, ls('c01') - 0.8), (sc_border, ls('c01') - 0.8, ls('c02') - 0.1), (sc_evac, ls('c02') - 0.1, ls('c04') - 0.2),
 (sc_hospital, ls('c04') - 0.2, ls('c05') - 0.1), (sc_tv, ls('c05') - 0.1, ls('c06') - 0.1), (sc_chaos, ls('c06') - 0.1, RS + 0.4),
 (sc_radio, RS + 0.4, ls('c07') - 0.2), (sc_resist, ls('c07') - 0.2, ls('c08') - 0.1), (sc_phone, ls('c08') - 0.1, ls('c09') - 0.15),
 (sc_lightsout, ls('c09') - 0.15, ls('c10') + 0.6), (sc_dial, ls('c10') + 0.6, le('c11') + 0.6), (sc_void, le('c11') + 0.6, ls('d01') - 0.6),
 (sc_wcity, ls('d01') - 0.6, ls('d05') - 0.2), (sc_apart, ls('d05') - 0.2, ls('d06') - 0.1), (sc_board, ls('d06') - 0.1, ls('d07') - 0.1),
 (sc_table, ls('d07') - 0.1, ls('d08') - 0.2), (sc_wcity, ls('d08') - 0.2, ls('d10') - 0.3), (sc_forest, ls('d10') - 0.3, ls('e01') - 0.6),
 (sc_survivor, ls('e01') - 0.6, ls('e05') - 0.2), (sc_meet, ls('e05') - 0.2, ls('e07') - 0.2), (sc_fire, ls('e07') - 0.2, ls('e11') - 0.3),
 (sc_montage, ls('e11') - 0.3, le('e15') + 0.25), (sc_black, le('e15') + 0.25, AZ - 0.05), (sc_logo, AZ - 0.05, DUR + 1),
]
XF = {sc_black: 0.5, sc_c26: 0.25, sc_logo: 0.15}
def background(t):
    acc = None; wsum = 0
    for k, (f, a, b) in enumerate(SC):
        xa = XF.get(f, 0.9); xb = XF.get(SC[k + 1][0], 0.9) if k + 1 < len(SC) else 0.9
        if a - xa / 2 <= t <= b + xb / 2:
            wgt = ss(a - xa / 2, a + xa / 2, t) * (1 - ss(b - xb / 2, b + xb / 2, t)) if k else (1 - ss(b - xb / 2, b + xb / 2, t))
            if k + 1 == len(SC): wgt = ss(a - xa / 2, a + xa / 2, t)
            if wgt > 1e-3:
                img = f(t); acc = img * wgt if acc is None else acc + img * wgt; wsum += wgt
    return acc / max(wsum, 1e-6) if acc is not None else np.zeros((h, w, 3), np.float32)

# ------------------------------------------------------------------ overlays (full res)
FS = FH / 1080 if not PORT else FW / 1080        # font scale
def card(frame, t, s, t0, t1, size, y=0.5, col=(235, 238, 242), font='oswald', weight='Bold', sp=None, fi=0.7, fo=0.7, drift=True):
    a = env(t, t0, t1, fi, fo)
    if a <= 0: return
    im = text_img(s, int(size * FS), font, weight, col, int((sp if sp is not None else size * 0.18) * FS))
    sc = 1 + (0.03 * (t - t0) / max(0.1, t1 - t0) if drift else 0)
    paste(frame, im, FW / 2, FH * y, a, sc, blur=(1 - a) * 6)

def lines_card(frame, t, rows, t0, t1, y=0.5):
    for k, (s, size, col, font, weight) in enumerate(rows):
        card(frame, t, s, t0 + k * 0.35, t1, size, y + k * size * 1.35 * FS / FH, col, font, weight)

SUBS = []
def build_subs():
    exec(open(f"{WD}/tts25/lines.py").read(), globals())
    TX = {i: tx for i, s_, tx, p in L}
    rep = {"Дві тисячі дев'ятнадцятий рік": '2019 рік', 'Дві тисячі двадцять шостий рік': '2026 рік', "ковід-дев'ятнадцять": 'COVID-19',
           'ковід-двадцять шість': 'COVID-26', 'Нексус-сім': 'NEXUS-7', 'десять місяців': '10 місяців', 'Світ ще': 'Світ іще'}
    TX['e16'] = 'AZOVSTAL'; TX['e16b'] = 'DayZ'; TX['e18'] = 'Остання зима.'
    for i, (a, b) in LS.items():
        s = TX[i]
        for k_, v_ in rep.items(): s = s.replace(k_, v_)
        parts = [p.strip() for p in s.replace('. ', '.|').replace('? ', '?|').split('|') if p.strip()]
        merged = []
        for p in parts:
            if merged and len(merged[-1]) + len(p) < 34: merged[-1] += ' ' + p
            else: merged.append(p)
        tot = sum(len(p) for p in merged); tt_ = a
        for p in merged:
            d = (b - a) * len(p) / tot; SUBS.append((tt_, tt_ + d, p)); tt_ += d
build_subs()
RADIO_SUBS = [(SC_T + 0.1, SC_T + 2.2, 'База! База, прийом!'), (SC_T + 2.3, SC_T + 5.5, 'Вони прорвались! Заражені прорвали периметр!'),
              (SC_T + 5.9, SC_T + 8.9, 'Їх занадто багато! Потрібна підтримка, негайно!'), (SC_T + 9.5, SC_T + 12.1, 'Відходимо! Всі назад! Назад!'),
              (DP_T + 0.1, DP_T + 1.9, 'Сьомий, доповідай.'), (DP_T + 2.4, DP_T + 4.3, 'Сьомий, ти мене чуєш?'), (DP_T + 4.7, DP_T + 6.3, 'Сьомий… відповідай.')]
def wrap(s, maxc):
    words = s.split(); rows = ['']
    for wd in words:
        if len(rows[-1]) + len(wd) + 1 > maxc and rows[-1]: rows.append(wd)
        else: rows[-1] = (rows[-1] + ' ' + wd).strip()
    return rows
def subtitle(frame, t, subs, y, size, col=(240, 241, 244), label=None, maxc=30):
    for a, b, s in subs:
        if a - 0.15 <= t <= b + 0.15:
            op = env(t, a - 0.15, b + 0.15, 0.15, 0.15)
            rows = wrap(s, maxc)
            for k, row in enumerate(rows):
                im = text_img(row, int(size * FS), 'inter', 'SemiBold', col, 0)
                sh = text_img(row, int(size * FS), 'inter', 'SemiBold', (0, 0, 0), 0).filter(ImageFilter.GaussianBlur(4 * FS))
                yy = FH * y + (k - (len(rows) - 1) / 2) * size * 1.3 * FS
                paste(frame, sh, FW / 2 + 2, yy + 3, op * 0.9); paste(frame, im, FW / 2, yy, op)
            if label:
                paste(frame, text_img(label, int(18 * FS), 'inter', 'Medium', (120, 230, 140), int(4 * FS)), FW / 2, FH * y - (len(rows) / 2 + 0.9) * size * 1.3 * FS, op * 0.85)

GRAIN = [np.random.default_rng(k).normal(0, 7, (FH // 2, FW // 2)).astype(np.int16) for k in range(6)]
VIG = None
def vignette():
    yy, xx = np.mgrid[0:FH, 0:FW].astype(np.float32)
    d = np.sqrt(((xx / FW - 0.5) * (FW / FH if not PORT else 1)) ** 2 + ((yy / FH - 0.5) * (1 if not PORT else FH / FW * 0.6)) ** 2)
    return (1 - 0.55 * np.clip(d - 0.25, 0, 1) ** 1.3)[..., None].astype(np.float32)
VIG = vignette()
LB = int(FH * 0.115) if not PORT else 0          # scope letterbox 2.39:1 on 16:9

def frame_at(t):
    bg = background(t)
    bg = np.clip(bg, 0, 1)
    pil = Image.fromarray((bg * 255).astype(np.uint8)).resize((FW, FH), Image.BILINEAR).convert('RGBA')
    # ---- text cards (the only on-screen words besides subtitles)
    Y = 0.5 if not PORT else 0.44
    card(pil, t, 'ГРУДЕНЬ 2019', ls('a01') - 0.2, le('a01') + 0.8, 86, Y, sp=26)
    card(pil, t, 'КИТАЙ  ·  УХАНЬ', ls('a02') - 0.1, le('a02') + 0.7, 40, Y + 0.075, (200, 190, 175), 'inter', 'Medium', sp=14)
    card(pil, t, 'COVID-19', le('a05') - 1.6, le('a05') + 1.0, 120, Y, (235, 230, 225), sp=20)
    yr = int(np.clip(2020 + (t - ls('a11')) / (le('a13') - ls('a11')) * 5, 2020, 2025))
    card(pil, t, str(yr), ls('a11') - 0.2, le('a13') + 0.2, 150, Y, (220, 215, 205), 'oswald', 'Light', sp=40, fi=0.8, fo=0.8, drift=False)
    card(pil, t, 'ЛЮТИЙ 2026', ls('b01') - 0.2, le('b01') + 0.7, 86, Y, (210, 230, 240), sp=26)
    card(pil, t, 'ЧОРНОРУСЬ', ls('b02') - 0.1, ls('b03') + 0.6, 64, 0.16 if not PORT else 0.2, (180, 215, 230), sp=30)
    card(pil, t, 'NEXUS-7', ls('b03') + 1.6, le('b03') + 0.9, 34, (MARK[1] - 0.075), (240, 120, 110), 'inter', 'SemiBold', sp=10)
    card(pil, t, 'COVID-26', le('b08') - 1.4, le('b08') + 1.4, 150, Y, (230, 40, 40), sp=24, fi=0.25)
    card(pil, t, 'ЗБЕРІГАЙТЕ СПОКІЙ', ls('c05') + 0.2, ls('c06') + 0.2, 64 if not PORT else 56, 0.42, (240, 240, 240), sp=10)
    card(pil, t, 'ЗАЛИШАЙТЕСЯ ВДОМА', ls('c05') + 0.6, ls('c06') + 0.2, 30, 0.42 + (0.075 if not PORT else 0.045), (200, 205, 215), 'inter', 'Medium', sp=10)
    card(pil, t, 'НЕМАЄ МЕРЕЖІ', ls('c08') + 1.2, ls('c09') + 0.3, 40, 0.5, (200, 205, 215), 'inter', 'Medium', sp=10)
    card(pil, t, 'ГРУДЕНЬ 2026', ls('d01') - 0.2, le('d01') + 0.8, 86, Y, (225, 235, 245), sp=26)
    card(pil, t, 'МИНУЛО 10 МІСЯЦІВ', ls('d02') - 0.1, le('d03') + 0.5, 36, Y + 0.075, (180, 195, 210), 'inter', 'Medium', sp=14)
    # chalk lesson on the board (scene d06)
    bo = env(t, ls('d06') - 0.1, ls('d07') + 0.3, 0.7, 0.7)
    if bo > 0:
        n = int(len('Тема уроку: Зима в рідному') * cl((t - ls('d06') + 0.2) / 2.2))
        paste(pil, text_img('Тема уроку: Зима в рідному'[:max(1, n)], int(46 * FS), 'inter', 'Light', (215, 222, 215), 2), FW * 0.5, FH * (0.33 if not PORT else 0.36), bo * 0.85)
    # final title
    lo = ss(AZ - 0.05, AZ + 0.9, t)
    if lo > 0:
        lw = int((330 if not PORT else 380) * FS)
        li = LOGO.resize((lw, int(LOGO.height * lw / LOGO.width)), Image.LANCZOS)
        paste(pil, li, FW / 2, FH * (0.36 if not PORT else 0.36), lo, 1 + 0.04 * (t - AZ) / 12)
    card(pil, t, 'AZOVSTAL DayZ', E['days'] - 0.3, DUR + 2, 74, 0.62 if not PORT else 0.52, (230, 233, 236), 'unbl', None, sp=8, fi=0.6, drift=False)
    card(pil, t, 'ОСТАННЯ ЗИМА', E['last_winter'] - 0.1, DUR + 2, 40, 0.71 if not PORT else 0.575, (197, 30, 50), 'unb', None, sp=20, fi=0.8, drift=False)
    card(pil, t, 'TikTok @azovstal_dayz   ·   YouTube @azovdayz', E['voice_end'] + 2.5, DUR + 2, 22, 0.82 if not PORT else 0.66, (150, 155, 162), 'inter', 'Medium', sp=3, fi=1.0, drift=False)
    # opening note: honest label
    card(pil, t, 'ХУДОЖНІЙ ПРОЛОГ  ·  АНІМАЦІЯ, НЕ ІГРОВИЙ ПРОЦЕС', 0.6, 4.4, 18, 0.86 if not PORT else 0.80, (150, 155, 162), 'inter', 'Medium', sp=5, drift=False)
    # radio subtitles (both formats) + narration subtitles (portrait only)
    if not PORT:
        subtitle(pil, t, RADIO_SUBS, 0.8, 34, (190, 250, 200), label='ЕФІР', maxc=60)
    else:
        subtitle(pil, t, RADIO_SUBS, 0.64, 46, (190, 250, 200), label='ЕФІР', maxc=26)
        if t < AZ - 0.3:
            subtitle(pil, t, SUBS, 0.735, 46, maxc=28)
    fr = np.asarray(pil.convert('RGB'), np.float32)
    fr *= VIG
    g = GRAIN[int(t * FPS) % len(GRAIN)]
    g = np.repeat(np.repeat(g, 2, 0), 2, 1)[..., None]
    fr = fr + g
    fade = ss(0, 1.2, t) * (1 - ss(DUR - 2.0, DUR - 0.1, t))
    fr *= fade
    out = np.clip(fr, 0, 255).astype(np.uint8)
    if LB: out[:LB] = 0; out[-LB:] = 0
    return out

if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'still':
        for a in sys.argv[2:]:
            Image.fromarray(frame_at(float(a))).save(f"{OUT}/still_{float(a):06.1f}.jpg", quality=88)
    elif mode == 'part':
        k, n = int(sys.argv[2]), int(sys.argv[3]); NF = int(DUR * FPS)
        a, b = k * NF // n, (k + 1) * NF // n
        p = subprocess.Popen(['ffmpeg', '-y', '-v', 'error', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{FW}x{FH}', '-r', str(FPS), '-i', '-',
                              '-c:v', 'libx264', '-preset', 'medium', '-crf', '17', '-pix_fmt', 'yuv420p', '-threads', '2', f"{OUT}/part{k}.mp4"], stdin=subprocess.PIPE)
        for i in range(a, b):
            p.stdin.write(frame_at(i / FPS).tobytes())
            if (i - a) % 240 == 0: print(f'part {k}: {i - a}/{b - a}', flush=True)
        p.stdin.close(); p.wait()
