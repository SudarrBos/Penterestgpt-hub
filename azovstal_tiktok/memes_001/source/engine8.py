"""Pseudo-3D first-person reconstruction engine for AZOVSTAL DAYZ memes.
Ground plane ray-cast + textured perspective quads + billboards, all numpy/PIL."""
import numpy as np, math
from PIL import Image, ImageDraw, ImageFilter

WD = "/tmp/claude-0/s/971302904775/scratchpad"
FOG = np.array([0.74, 0.77, 0.81], np.float32)
SKY_TOP = np.array([0.46, 0.52, 0.60], np.float32)
SKY_HOR = np.array([0.76, 0.79, 0.83], np.float32)


def hexc(h):
    h = h.lstrip('#'); return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


# ---------------------------------------------------------------- noise textures
def _noise_tile(n, seed, octaves=5, base=8):
    """Periodic (tileable) fractal noise via spectral synthesis."""
    r = np.random.default_rng(seed)
    wn = r.standard_normal((n, n))
    fx = np.fft.fftfreq(n)[None, :]; fy = np.fft.fftfreq(n)[:, None]
    fr = np.sqrt(fx * fx + fy * fy); fr[0, 0] = 1
    lo = base / n
    amp = 1 / np.maximum(fr, lo) ** 1.6
    amp[fr > base * 2 ** (octaves) / n] *= 0.2
    out = np.real(np.fft.ifft2(np.fft.fft2(wn) * amp)).astype(np.float32)
    return (out - out.mean()) / (out.std() + 1e-6)


NT = {}


def ntex(k):
    if k not in NT:
        NT[k] = _noise_tile(1024, 100 + k)
    return NT[k]


def samp(tex, u, v):
    n = tex.shape[0]
    return tex[(v.astype(np.int64) % n), (u.astype(np.int64) % n)]


# ---------------------------------------------------------------- camera
class Cam:
    def __init__(self, x=0., y=1.7, z=0., yaw=0., pitch=0., roll=0., hfov=62.):
        self.x, self.y, self.z, self.yaw, self.pitch, self.roll, self.hfov = x, y, z, yaw, pitch, roll, hfov

    def basis(self):
        ya, p = math.radians(self.yaw), math.radians(self.pitch)
        fw = np.array([math.sin(ya) * math.cos(p), math.sin(p), math.cos(ya) * math.cos(p)])
        rt = np.array([math.cos(ya), 0.0, -math.sin(ya)])
        up = np.cross(fw, rt)
        up = -up if up[1] < 0 else up
        return fw, rt, up


# ---------------------------------------------------------------- homography
def homography(dst, src):
    A, b = [], []
    for (x, y), (u, v) in zip(dst, src):
        A.append([x, y, 1, 0, 0, 0, -u * x, -u * y]); b.append(u)
        A.append([0, 0, 0, x, y, 1, -v * x, -v * y]); b.append(v)
    try:
        return np.linalg.solve(np.array(A, np.float64), np.array(b, np.float64))
    except np.linalg.LinAlgError:
        return None


# ---------------------------------------------------------------- renderer
class World:
    def __init__(self, ground_fn, treeline_seed=1, tl_amp=1.0, fogd=260.0):
        self.ground_fn = ground_fn
        self.quads = []  # dict(img, P (4x3), normal or None, shade)
        self.bbs = []    # dict(img, x, z, y0, h, key)
        r = np.random.default_rng(treeline_seed)
        az = np.linspace(0, 2 * np.pi, 3600, endpoint=False)
        tl = np.zeros_like(az)
        for k in range(1, 40):
            tl += r.standard_normal() / k ** 0.9 * np.sin(k * az + r.uniform(0, 6.28))
        tl += 0.25 * np.sin(np.linspace(0, 380 * 2 * np.pi, 3600)) * r.uniform(size=3600)
        tl = (tl - tl.min()) / (tl.max() - tl.min())
        self.tl = (0.35 + 1.8 * tl) * tl_amp      # degrees
        self.fogd = fogd

    def quad(self, img, P, cull=True, shade=1.0):
        P = np.array(P, np.float64)
        n = np.cross(P[1] - P[0], P[3] - P[0]); n /= np.linalg.norm(n) + 1e-9
        self.quads.append(dict(img=img, P=P, n=n if cull else None, shade=shade, c=P.mean(0)))

    def bb(self, img, x, z, y0, h, dyn=None):
        d = dict(img=img, x=x, z=z, y0=y0, h=h, dyn=dyn)
        self.bbs.append(d); return d

    def box(self, cx, cz, w, d, h, tex_front, tex_side, y0=0.0, rot=0.0, roof=None, ridge=0.0, tex_back=None, shade=(1.0, 0.82, 0.9, 0.75)):
        c, s = math.cos(math.radians(rot)), math.sin(math.radians(rot))
        def L(lx, ly, lz):
            return (cx + lx * c + lz * s, y0 + ly, cz - lx * s + lz * c)
        hw, hd = w / 2, d / 2
        tex_back = tex_back or tex_front
        # front (-z local), normal pointing -z: order TL,TR,BR,BL as seen from outside
        self.quad(tex_front, [L(-hw, tex_front.info.get('top', h), -hd), L(hw, tex_front.info.get('top', h), -hd), L(hw, 0, -hd), L(-hw, 0, -hd)], shade=shade[0])
        self.quad(tex_back, [L(hw, tex_back.info.get('top', h), hd), L(-hw, tex_back.info.get('top', h), hd), L(-hw, 0, hd), L(hw, 0, hd)], shade=shade[3])
        self.quad(tex_side, [L(hw, h, -hd), L(hw, h, hd), L(hw, 0, hd), L(hw, 0, -hd)], shade=shade[1])
        self.quad(tex_side, [L(-hw, h, hd), L(-hw, h, -hd), L(-hw, 0, -hd), L(-hw, 0, hd)], shade=shade[2])
        if roof is not None:
            ov = 0.4
            if ridge > 0:
                self.quad(roof, [L(-hw - ov, h + ridge, 0), L(hw + ov, h + ridge, 0), L(hw + ov, h - 0.25, -hd - ov), L(-hw - ov, h - 0.25, -hd - ov)], shade=1.0)
                self.quad(roof, [L(hw + ov, h + ridge, 0), L(-hw - ov, h + ridge, 0), L(-hw - ov, h - 0.25, hd + ov), L(hw + ov, h - 0.25, hd + ov)], shade=0.92)
            else:
                self.quad(roof, [L(-hw, h, hd), L(hw, h, hd), L(hw, h, -hd), L(-hw, h, -hd)], shade=1.0)

    # ------------------------------------------------------------
    def render(self, cam, RW, RH, t=0.0, extra_bbs=()):
        fw, rt, up = cam.basis()
        f = (RW / 2) / math.tan(math.radians(cam.hfov / 2))
        cx, cy = RW / 2, RH / 2
        px = (np.arange(RW, dtype=np.float32) - cx + 0.5)[None, :]
        py = (np.arange(RH, dtype=np.float32) - cy + 0.5)[:, None]
        dx = fw[0] * f + rt[0] * px - up[0] * py
        dy = fw[1] * f + rt[1] * px - up[1] * py
        dz = fw[2] * f + rt[2] * px - up[2] * py
        dn = np.sqrt(dx * dx + dy * dy + dz * dz)
        el = np.degrees(np.arcsin(np.clip(dy / dn, -1, 1)))
        az = np.arctan2(dx, dz)
        # sky
        k = np.clip(el / 40.0, 0, 1)[..., None]
        img = SKY_HOR * (1 - k) + SKY_TOP * k
        cl = samp(ntex(7), (az / (2 * np.pi)) * 2048 + t * 6, np.clip(el, 0, 90) * 22)
        cl2 = np.clip(cl * 0.5 + 0.2, 0, 1) * np.clip(el / 6, 0, 1) * (1 - np.clip(el / 70, 0, 1))
        img = img + (cl2[..., None] * 0.08)
        # treeline
        ai = ((az / (2 * np.pi)) % 1.0 * 3600).astype(np.int64) % 3600
        tlh = self.tl[ai]
        tmask = (el > -0.5) & (el < tlh)
        tcol = np.array([0.52, 0.57, 0.62], np.float32)
        img = np.where(tmask[..., None], tcol + 0.03 * samp(ntex(3), ai * 3.0, el * 60)[..., None], img)
        # ground
        g = dy < -1e-4
        tt = np.where(g, -cam.y / np.where(g, dy, -1), 0)
        X = cam.x + tt * dx; Z = cam.z + tt * dz
        dist = tt * dn
        gcol = self.ground_fn(X, Z, dist)
        fk = (1 - np.exp(-dist / self.fogd))[..., None]
        gcol = gcol * (1 - fk) + FOG * fk
        # merge horizon softly: far ground hidden behind treeline / horizon blur
        hz = np.clip((-el) / 0.35, 0, 1)[..., None]
        img = np.where(g[..., None], gcol * hz + img * (1 - hz), img).astype(np.float32)

        # ---- objects
        C = np.array([cam.x, cam.y, cam.z])
        items = []
        for q in self.quads:
            if q['n'] is not None and np.dot(q['n'], C - q['c']) <= 0:
                continue
            d = np.linalg.norm(q['c'] - C)
            items.append((d, 'q', q))
        for b in list(self.bbs) + list(extra_bbs):
            x, z = (b['dyn'](t) if b.get('dyn') else (b['x'], b['z']))
            d = math.hypot(x - cam.x, z - cam.z)
            items.append((d, 'b', dict(b, x=x, z=z)))
        items.sort(key=lambda a: -a[0])
        canvas = img
        for d, kind, o in items:
            if kind == 'q':
                canvas = self._draw_quad(canvas, o, C, fw, rt, up, f, cx, cy, RW, RH)
            else:
                canvas = self._draw_bb(canvas, o, C, fw, rt, up, f, cx, cy, RW, RH)
        return canvas

    def _fog_rgba(self, a, dist):
        k = 1 - math.exp(-dist / self.fogd)
        if k > 0.004:
            a[..., :3] = a[..., :3] * (1 - k) + FOG * k
        return a

    def _comp(self, canvas, a, x0, y0):
        h, w = a.shape[:2]
        RH, RW = canvas.shape[:2]
        xa, ya, xb, yb = max(0, x0), max(0, y0), min(RW, x0 + w), min(RH, y0 + h)
        if xb <= xa or yb <= ya:
            return canvas
        sub = a[ya - y0:yb - y0, xa - x0:xb - x0]
        al = sub[..., 3:4]
        canvas[ya:yb, xa:xb] = canvas[ya:yb, xa:xb] * (1 - al) + sub[..., :3] * al
        return canvas

    def _draw_bb(self, canvas, o, C, fw, rt, up, f, cx, cy, RW, RH):
        P = np.array([o['x'], o['y0'], o['z']]) - C
        zc = P @ fw
        if zc < 0.3:
            return canvas
        sx = cx + f * (P @ rt) / zc
        sy = cy - f * (P @ up) / zc
        hp = f * o['h'] / zc
        if hp < 2:
            return canvas
        im = o['img']
        wp = hp * im.width / im.height
        if sx + wp / 2 < 0 or sx - wp / 2 > RW or sy - hp > RH or sy < 0:
            return canvas
        r = im.resize((max(1, int(wp)), max(1, int(hp))), Image.BILINEAR if hp > im.height * 0.5 else Image.BOX)
        a = np.asarray(r, np.float32) / 255
        a = self._fog_rgba(a.copy(), math.sqrt(P @ P))
        return self._comp(canvas, a, int(sx - wp / 2), int(sy - hp))

    def _draw_quad(self, canvas, q, C, fw, rt, up, f, cx, cy, RW, RH, near=0.15):
        P = q['P'] - C
        zc = P @ fw; xc = P @ rt; yc = P @ up
        im = q['img']
        uv = np.array([[0, 0], [im.width, 0], [im.width, im.height], [0, im.height]], np.float64)
        pts = []
        for i in range(4):
            j = (i + 1) % 4
            if zc[i] >= near:
                pts.append((xc[i], yc[i], zc[i], uv[i]))
            if (zc[i] >= near) != (zc[j] >= near):
                s = (near - zc[i]) / (zc[j] - zc[i])
                pts.append((xc[i] + s * (xc[j] - xc[i]), yc[i] + s * (yc[j] - yc[i]), near, uv[i] + s * (uv[j] - uv[i])))
        if len(pts) < 3:
            return canvas
        scr = np.array([[cx + f * x / z, cy - f * y / z] for x, y, z, _ in pts])
        uvs = np.array([p[3] for p in pts])
        x0, y0 = max(0, int(scr[:, 0].min())), max(0, int(scr[:, 1].min()))
        x1, y1 = min(RW, int(math.ceil(scr[:, 0].max()))), min(RH, int(math.ceil(scr[:, 1].max())))
        if x1 - x0 < 1 or y1 - y0 < 1:
            return canvas
        # choose 4 well spread points
        idx = list(range(len(pts)))
        while len(idx) > 4:
            best, bi = None, None
            for k in range(len(idx)):
                a_, b_, c_ = scr[idx[k - 1]], scr[idx[k]], scr[idx[(k + 1) % len(idx)]]
                ar = abs((b_[0] - a_[0]) * (c_[1] - a_[1]) - (c_[0] - a_[0]) * (b_[1] - a_[1]))
                if best is None or ar < best:
                    best, bi = ar, k
            idx.pop(bi)
        if len(idx) == 3:  # triangle: add midpoint of an edge (plane mapping still valid)
            m = (pts[idx[0]][:3], pts[idx[1]][:3])
            mx = [(m[0][k] + m[1][k]) / 2 for k in range(3)]
            mu = (uvs[idx[0]] + uvs[idx[1]]) / 2
            # midpoint of edge in 3D: perspective-correct screen pos
            sp = np.array([cx + f * mx[0] / mx[2], cy - f * mx[1] / mx[2]])
            dst = [scr[idx[0]], sp, scr[idx[1]], scr[idx[2]]]
            src = [uvs[idx[0]], mu, uvs[idx[1]], uvs[idx[2]]]
            # collinear (edge midpoint) -> use centroid in 3D instead
            cen = [sum(pts[i][k] for i in idx) / 3 for k in range(3)]
            cu = sum(uvs[i] for i in idx) / 3
            dst[1] = np.array([cx + f * cen[0] / cen[2], cy - f * cen[1] / cen[2]]); src[1] = cu
        else:
            dst = [scr[i] for i in idx]; src = [uvs[i] for i in idx]
        H8 = homography([(p[0] - x0, p[1] - y0) for p in dst], src)
        if H8 is None:
            return canvas
        out = im.transform((x1 - x0, y1 - y0), Image.PERSPECTIVE, tuple(H8), Image.BILINEAR)
        a = np.asarray(out, np.float32) / 255
        if len(pts) != 4:
            m = Image.new('L', (x1 - x0, y1 - y0), 0)
            ImageDraw.Draw(m).polygon([(p[0] - x0, p[1] - y0) for p in scr], fill=255)
            a = a.copy(); a[..., 3] *= np.asarray(m, np.float32) / 255
        else:
            a = a.copy()
        a[..., :3] *= q['shade']
        a = self._fog_rgba(a, float(np.linalg.norm(q['c'] - C)))
        return self._comp(canvas, a, x0, y0)


# ---------------------------------------------------------------- sprite / texture factory
def _aa(im, s=2):
    return im.resize((im.width // s, im.height // s), Image.LANCZOS)


def pine(seed, hpx=520, snow=0.7):
    r = np.random.default_rng(seed)
    S = 2; Hh = hpx * S; Ww = int(Hh * r.uniform(0.42, 0.55))
    im = Image.new('RGBA', (Ww, Hh), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    cxp = Ww / 2
    d.rectangle([cxp - Ww * 0.03, Hh * 0.8, cxp + Ww * 0.03, Hh], fill=(48, 40, 36, 255))
    tiers = r.integers(8, 12)
    for i in range(tiers):
        fr = i / tiers
        yb = Hh * (0.9 - 0.85 * fr); yt = yb - Hh * r.uniform(0.16, 0.22)
        hw = Ww * 0.5 * (1 - fr) ** 0.9 * r.uniform(0.85, 1.0)
        pts = [(cxp, yt)]
        n = 9
        for k in range(n + 1):
            xx = cxp - hw + 2 * hw * k / n
            yy = yb + (r.uniform(-1, 1) * Hh * 0.012) - (Hh * 0.02 if k % 2 else 0)
            pts.append((xx, yy))
        pts = pts[:1] + pts[1:]
        g = int(r.uniform(26, 38))
        d.polygon(pts, fill=(g - 6, g + 10, g + 2, 255))
        if snow > 0:
            sp = [(cxp, yt + Hh * 0.01)]
            for k in range(n + 1):
                xx = cxp - hw * 0.9 + 1.8 * hw * k / n
                sp.append((xx, yt + (yb - yt) * r.uniform(0.35, 0.6)))
            sp.append((cxp, yt + (yb - yt) * 0.25))
            c = int(205 + 25 * r.uniform())
            d.polygon(sp[:1] + sp[1:-1], fill=(c, c + 6, c + 14, int(255 * snow)))
    return _aa(im, S)


def bare_tree(seed, hpx=560):
    r = np.random.default_rng(seed)
    S = 2; Hh = hpx * S; Ww = int(Hh * 0.75)
    im = Image.new('RGBA', (Ww, Hh), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    def br(x, y, ang, ln, w, dep):
        x2 = x + math.sin(ang) * ln; y2 = y - math.cos(ang) * ln
        d.line([(x, y), (x2, y2)], fill=(58, 54, 52, 255), width=max(1, int(w)))
        if dep > 0:
            for _ in range(r.integers(2, 4)):
                br(x2, y2, ang + r.uniform(-0.75, 0.75), ln * r.uniform(0.6, 0.78), w * 0.62, dep - 1)
    br(Ww / 2, Hh, r.uniform(-0.05, 0.05), Hh * 0.3, Hh * 0.03, 6)
    return _aa(im, S)


def plank_tex(wm, hm, ppm=90, base=(52, 56, 62), seed=0, gaps=True, top_snow=True, var=14, vertical=True):
    r = np.random.default_rng(seed)
    w, h = int(wm * ppm), int(hm * ppm)
    a = np.zeros((h, w, 4), np.float32); a[..., 3] = 255
    pw = int(0.16 * ppm)
    n = ntex(11)
    yy, xx = np.mgrid[0:h, 0:w]
    grain = n[(yy * 3) % 1024, (xx // 2 * 7) % 1024] if vertical else n[(yy // 2 * 7) % 1024, (xx * 3) % 1024]
    idx = (xx // pw) if vertical else (yy // pw)
    off = r.uniform(-var, var, size=idx.max() + 2)[idx]
    for c in range(3):
        a[..., c] = base[c] + off + grain * 6
    pos = (xx % pw) if vertical else (yy % pw)
    if gaps:
        gap = pos < max(1, pw // 14)
        a[gap, :3] *= 0.35
    if top_snow:
        sn = yy < (0.06 * ppm + 4 * np.sin(xx / 13.0))
        a[sn, :3] = [222, 228, 236]
    a[..., :3] = np.clip(a[..., :3], 0, 255)
    return Image.fromarray(a.astype(np.uint8), 'RGBA')


def metal_tex(wm, hm, ppm=70, seed=0, base=(118, 122, 126), rust=0.5):
    r = np.random.default_rng(seed)
    w, h = int(wm * ppm), int(hm * ppm)
    yy, xx = np.mgrid[0:h, 0:w]
    corr = np.sin(xx / (0.04 * ppm) * np.pi) * 10
    n = ntex(12)[(yy * 2) % 1024, (xx * 2) % 1024]
    n2 = ntex(13)[(yy // 2) % 1024, (xx // 2) % 1024]
    a = np.zeros((h, w, 4), np.float32); a[..., 3] = 255
    for c in range(3):
        a[..., c] = base[c] + corr + n * 7
    rs = np.clip((n2 - 0.6) * rust, 0, 1)
    a[..., :3] = a[..., :3] * (1 - rs[..., None]) + np.array([112, 62, 38]) * rs[..., None]
    # streaks
    st = (ntex(14)[(yy // 6) % 1024, (xx * 5) % 1024] > 1.3)
    a[st, :3] *= 0.82
    a[..., :3] = np.clip(a[..., :3], 0, 255)
    return Image.fromarray(a.astype(np.uint8), 'RGBA')


def patch_wall(wm, hm, seed, ppm=60, crown=True):
    """Absurd base wall: patchwork of planks + metal sheets + beams + barbed wire."""
    r = np.random.default_rng(seed)
    w, h = int(wm * ppm), int(hm * ppm)
    im = Image.new('RGBA', (w, h), (0, 0, 0, 255))
    x = 0
    while x < w:
        pw = int(r.uniform(1.5, 3.2) * ppm)
        y = 0
        while y < h:
            ph = int(r.uniform(1.6, 3.0) * ppm)
            if r.uniform() < 0.55:
                t = plank_tex(pw / ppm + 0.1, ph / ppm + 0.1, ppm, base=tuple(int(v) for v in r.choice([[86, 70, 54], [70, 60, 50], [96, 82, 62], [58, 56, 56]])), seed=int(r.integers(1e6)), top_snow=False, var=10, vertical=r.uniform() < 0.7)
            else:
                t = metal_tex(pw / ppm + 0.1, ph / ppm + 0.1, ppm, seed=int(r.integers(1e6)), base=tuple(int(v) for v in r.choice([[118, 122, 126], [92, 98, 104], [128, 120, 110]])), rust=r.uniform(0.05, 0.4))
            im.paste(t.crop((0, 0, pw, ph)), (x, y))
            y += ph
        x += pw
    d = ImageDraw.Draw(im)
    for yb in np.arange(0, hm, 3.0):
        d.rectangle([0, int(yb * ppm), w, int(yb * ppm) + int(0.18 * ppm)], fill=(52, 44, 36, 255))
    for xb in np.arange(0, wm, 4.0):
        d.rectangle([int(xb * ppm), 0, int(xb * ppm) + int(0.22 * ppm), h], fill=(48, 40, 34, 255))
    # nails / bolts
    for _ in range(int(wm * hm * 1.5)):
        xx, yy_ = r.uniform(0, w), r.uniform(0, h)
        d.ellipse([xx - 2, yy_ - 2, xx + 2, yy_ + 2], fill=(40, 40, 42, 255))
    # snow on top
    d.rectangle([0, 0, w, int(0.12 * ppm)], fill=(222, 228, 236, 255))
    a = np.asarray(im).copy()
    if crown:  # barbed wire: transparent area above with wire loops
        top = int(0.9 * ppm)
        b = Image.new('RGBA', (w, h + top), (0, 0, 0, 0))
        b.paste(Image.fromarray(a), (0, top))
        d = ImageDraw.Draw(b)
        for xp in range(0, w, int(1.6 * ppm)):
            d.line([(xp, top), (xp, 0)], fill=(40, 40, 40, 255), width=max(2, ppm // 20))
        for k in range(3):
            pts = [(xx, top * (0.2 + 0.25 * k) + 6 * math.sin(xx / 7.0 + k)) for xx in range(0, w, 4)]
            d.line(pts, fill=(60, 60, 62, 255), width=2)
            for xx in range(0, w, int(0.25 * ppm)):
                yv = top * (0.2 + 0.25 * k)
                d.line([(xx - 4, yv - 4), (xx + 4, yv + 4)], fill=(60, 60, 62, 255), width=2)
        b.info['crown_m'] = 0.9
        return b
    return Image.fromarray(a)


def house_front(wm, wall_h, ridge, seed, ppm=80, col=None, door=False):
    r = np.random.default_rng(seed)
    w, h = int(wm * ppm), int((wall_h + ridge) * ppm)
    col = col or tuple(int(v) for v in r.choice([[150, 140, 118], [110, 124, 116], [138, 112, 92], [120, 120, 124], [160, 152, 138]]))
    pl = plank_tex(wm, wall_h + ridge, ppm, base=col, seed=seed, gaps=True, top_snow=False, var=8, vertical=False)
    a = np.asarray(pl).copy()
    # gable mask
    yy, xx = np.mgrid[0:h, 0:w]
    gh = ridge * ppm
    yline = gh * (np.abs(xx - w / 2) / (w / 2))
    a[..., 3] = np.where(yy >= yline, 255, 0)
    im = Image.fromarray(a, 'RGBA'); d = ImageDraw.Draw(im)
    nwin = max(1, int(wm / 2.6))
    for k in range(nwin):
        x = (k + 0.5) * w / nwin
        y = gh + wall_h * ppm * 0.32
        ww, wh = 0.9 * ppm, 1.15 * ppm
        if door and k == nwin - 1 and nwin > 1:
            d.rectangle([x - 0.5 * ppm, h - 2.1 * ppm, x + 0.5 * ppm, h], fill=(60, 46, 36, 255), outline=(230, 232, 234, 255), width=4)
            continue
        d.rectangle([x - ww / 2 - 6, y - 6, x + ww / 2 + 6, y + wh + 6], fill=(232, 232, 228, 255))
        d.rectangle([x - ww / 2, y, x + ww / 2, y + wh], fill=(28, 34, 42, 255))
        d.line([(x, y), (x, y + wh)], fill=(232, 232, 228, 255), width=5)
        d.line([(x - ww / 2, y + wh * 0.35), (x + ww / 2, y + wh * 0.35)], fill=(232, 232, 228, 255), width=5)
        d.rectangle([x - ww / 2 - 10, y + wh + 6, x + ww / 2 + 10, y + wh + 16], fill=(225, 230, 236, 255))
    if ridge > 0:  # small attic window
        d.rectangle([w / 2 - 0.3 * ppm, gh * 0.45, w / 2 + 0.3 * ppm, gh * 0.45 + 0.5 * ppm], fill=(28, 34, 42, 255), outline=(220, 220, 216, 255), width=4)
    # snow drift at base
    d.rectangle([0, h - 0.25 * ppm, w, h], fill=(220, 226, 234, 255))
    im.info['top'] = wall_h + ridge
    return im


def house_side(dm, wall_h, seed, ppm=80, col=None):
    r = np.random.default_rng(seed)
    col = col or tuple(int(v) for v in r.choice([[150, 140, 118], [110, 124, 116], [138, 112, 92], [120, 120, 124]]))
    im = plank_tex(dm, wall_h, ppm, base=col, seed=seed + 1, gaps=True, top_snow=False, var=8, vertical=False)
    d = ImageDraw.Draw(im); w, h = im.size
    nwin = max(1, int(dm / 3))
    for k in range(nwin):
        x = (k + 0.5) * w / nwin; y = wall_h * ppm * 0.32; ww, wh = 0.9 * ppm, 1.15 * ppm
        d.rectangle([x - ww / 2 - 6, y - 6, x + ww / 2 + 6, y + wh + 6], fill=(232, 232, 228, 255))
        d.rectangle([x - ww / 2, y, x + ww / 2, y + wh], fill=(28, 34, 42, 255))
        d.line([(x, y), (x, y + wh)], fill=(232, 232, 228, 255), width=5)
    d.rectangle([0, h - 0.25 * ppm, w, h], fill=(220, 226, 234, 255))
    return im


def roof_tex(seed, wm=8, hm=4, ppm=60):
    w, h = int(wm * ppm), int(hm * ppm)
    yy, xx = np.mgrid[0:h, 0:w]
    n = ntex(15)[(yy * 2) % 1024, (xx * 2) % 1024]
    a = np.zeros((h, w, 4), np.float32); a[..., 3] = 255
    v = 214 + n * 8
    a[..., 0] = v; a[..., 1] = v + 6; a[..., 2] = v + 15
    edge = yy > h - 0.12 * ppm
    a[edge, :3] = [70, 58, 50]
    return Image.fromarray(np.clip(a, 0, 255).astype(np.uint8), 'RGBA')


def rail_fence_tex(wm, ppm=80):
    w, h = int(wm * ppm), int(1.3 * ppm)
    im = Image.new('RGBA', (w, h), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    for xp in np.arange(0.1, wm, 2.5):
        d.rectangle([xp * ppm, 0, xp * ppm + 0.12 * ppm, h], fill=(70, 60, 52, 255))
        d.rectangle([xp * ppm, 0, xp * ppm + 0.12 * ppm, 0.05 * ppm], fill=(225, 230, 236, 255))
    for yr in (0.25, 0.7):
        d.rectangle([0, yr * ppm, w, yr * ppm + 0.09 * ppm], fill=(86, 74, 62, 255))
        d.rectangle([0, yr * ppm - 0.03 * ppm, w, yr * ppm], fill=(225, 230, 236, 230))
    return im


def road_post():
    im = Image.new('RGBA', (40, 300), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rectangle([6, 0, 34, 300], fill=(236, 236, 236, 255))
    d.rectangle([6, 30, 34, 70], fill=(30, 30, 30, 255))
    d.rectangle([6, 36, 34, 52], fill=(200, 40, 40, 255))
    d.rectangle([28, 0, 34, 300], fill=(190, 190, 192, 255))
    return im


def hay_bale(seed):
    r = np.random.default_rng(seed)
    S = 2; w, h = 300 * S, 220 * S
    im = Image.new('RGBA', (w, h), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.ellipse([0, h * 0.05, w, h], fill=(150, 128, 82, 255))
    for k in range(40):
        x = r.uniform(0.1, 0.9) * w; y = r.uniform(0.3, 0.9) * h
        d.line([(x, y), (x + r.uniform(-30, 30), y + r.uniform(5, 25))], fill=(118, 98, 60, 255), width=3)
    d.chord([w * 0.05, 0, w * 0.95, h * 0.55], 180, 360, fill=(226, 232, 238, 255))
    return _aa(im, S)


def grass_tuft(seed, w=500, h=260):
    r = np.random.default_rng(seed)
    S = 2; W_, H_ = w * S, h * S
    im = Image.new('RGBA', (W_, H_), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.ellipse([-W_ * 0.1, H_ * 0.55, W_ * 1.1, H_ * 1.5], fill=(222, 228, 236, 255))
    for k in range(260):
        x = r.uniform(0.02, 0.98) * W_; L = r.uniform(0.35, 1.0) * H_
        ang = r.uniform(-0.35, 0.35)
        c = int(r.uniform(110, 160))
        d.line([(x, H_ * 0.85), (x + math.sin(ang) * L, H_ * 0.85 - math.cos(ang) * L)], fill=(c, int(c * 0.86), int(c * 0.55), 255), width=3)
    return _aa(im, S)


def car_side():
    S = 2; L, Hc = 640 * S, 250 * S
    im = Image.new('RGBA', (L, Hc), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    s = S
    body = [(14, 190), (20, 140), (70, 126), (150, 120), (215, 60), (240, 52), (470, 52), (560, 62), (610, 118), (628, 132), (632, 190), (600, 205), (40, 205)]
    body = [(x * s, y * s) for x, y in body]
    d.polygon(body, fill=(34, 37, 42, 255))
    win = [(228, 66), (330, 64), (330, 120), (172, 122)]
    d.polygon([(x * s, y * s) for x, y in win], fill=(78, 92, 104, 255))
    win2 = [(342, 64), (462, 64), (540, 70), (585, 120), (342, 120)]
    d.polygon([(x * s, y * s) for x, y in win2], fill=(70, 84, 96, 255))
    d.line([(236 * s, 70 * s), (300 * s, 70 * s)], fill=(150, 165, 175, 255), width=3 * s)
    d.rectangle([334 * s, 64 * s, 342 * s, 122 * s], fill=(28, 30, 34, 255))
    d.line([(20 * s, 150 * s), (626 * s, 150 * s)], fill=(60, 64, 70, 255), width=3 * s)
    d.rectangle([14 * s, 136 * s, 40 * s, 150 * s], fill=(220, 220, 200, 255))
    d.rectangle([614 * s, 140 * s, 630 * s, 156 * s], fill=(150, 30, 30, 255))
    d.rectangle([240 * s, 52 * s, 470 * s, 58 * s], fill=(225, 230, 236, 255))  # snow on roof
    for wx in (128, 510):
        d.ellipse([(wx - 52) * s, 148 * s, (wx + 52) * s, 250 * s], fill=(16, 16, 18, 255))
        d.ellipse([(wx - 28) * s, 172 * s, (wx + 28) * s, 226 * s], fill=(110, 114, 118, 255))
        d.ellipse([(wx - 10) * s, 190 * s, (wx + 10) * s, 208 * s], fill=(50, 52, 56, 255))
    return _aa(im, S)


def runway_tex():
    pass
